"""Persistent synchronization settings; workers run only while the app is running."""
import json
import threading
from datetime import datetime, timezone


def stamp():
    return datetime.now(timezone.utc).isoformat()


class SyncJobs:
    def __init__(self, connect, callbacks):
        self.connect, self.callbacks = connect, callbacks
        self.locks = {name: threading.Lock() for name in callbacks}
        self.settings_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None

    def _read(self, key, default):
        with self.connect() as db:
            row = db.execute('SELECT value FROM metadata WHERE key=?', (key,)).fetchone()
        return json.loads(row['value']) if row else default

    def _write(self, key, value):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO metadata VALUES (?,?)', (key, json.dumps(value)))

    def state(self):
        settings = self._read('auto_sync_settings', {})
        result = {}
        for name in self.callbacks:
            interval = settings.get(name, 0)
            status = self._read('sync_job_' + name, {})
            previous = status.get('last_attempt')
            next_time = (datetime.fromisoformat(previous).timestamp() + interval * 60) if previous and interval else None
            result[name] = {**status, 'interval_minutes': interval, 'running': self.locks[name].locked(),
                            'next_run': datetime.fromtimestamp(next_time, timezone.utc).isoformat() if next_time else None}
        return {'jobs': result}

    def configure(self, body):
        values = {name: body.get(name) for name in self.callbacks}
        if any(type(n) is not int or (n != 0 and not 1 <= n <= 10080) for n in values.values()):
            raise ValueError('Intervalle invalide : 0 pour désactiver, ou 1 à 10080 minutes.')
        with self.settings_lock:
            self._write('auto_sync_settings', values)
        return self.state()

    def run(self, name):
        if not self.locks[name].acquire(blocking=False):
            raise ValueError('Une synchronisation est déjà en cours.')
        status = {}
        try:
            status = self._read('sync_job_' + name, {})
            status.update(last_attempt=stamp(), error='', warnings=[])
            self._write('sync_job_' + name, status)
            result = self.callbacks[name]()
            warnings = result.get('warnings', [])
            if isinstance(warnings, int):
                warnings = [f'{warnings} machine(s) avec une découverte partielle.'] if warnings else []
            status.update(last_finished=stamp(), warnings=warnings, count=result.get('count', 0), error='')
            if not warnings:
                status['last_success'] = status['last_finished']
            self._write('sync_job_' + name, status)
            return result
        except Exception as exc:
            # Never persist raw unexpected errors, which may contain credentials.
            status.update(last_finished=stamp(), error=str(exc) if isinstance(exc, ValueError) else 'Erreur interne pendant la synchronisation.')
            self._write('sync_job_' + name, status)
            raise
        finally:
            self.locks[name].release()

    def run_due(self):
        for name, state in self.state()['jobs'].items():
            if not state['interval_minutes'] or state['running']:
                continue
            if state['next_run'] and datetime.fromisoformat(state['next_run']).timestamp() > datetime.now(timezone.utc).timestamp():
                continue
            def worker(job=name):
                try:
                    self.run(job)
                except Exception:
                    pass  # The outcome is persisted by run().
            threading.Thread(target=worker, daemon=True, name='sync-' + name).start()

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        def loop():
            while not self.stop_event.is_set():
                try:
                    self.run_due()
                except Exception:
                    pass  # Retry after transient local database failures.
                self.stop_event.wait(2)
        self.thread = threading.Thread(target=loop, daemon=True, name='auto-sync')
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)
