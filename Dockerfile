# syntax=docker/dockerfile:1
#
# PVE IPAM — image minimale. L'application n'a AUCUNE dépendance externe
# (Python stdlib uniquement) : il n'y a donc pas de `pip install`.
#
# Les données persistantes (base SQLite chiffrée + clé `secret.key`) vivent dans
# le volume /app/data. Pensez à sauvegarder ce volume — et à garder `secret.key`
# hors de la même sauvegarde que la base, sinon le chiffrement ne protège plus.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    IPAM_HOST=0.0.0.0 \
    IPAM_PORT=8080 \
    IPAM_DB=/app/data/ipam.sqlite3
# En production derrière un reverse-proxy HTTPS, passez aussi :
#   IPAM_COOKIE_SECURE=true       (cookies Secure + HSTS)
#   IPAM_PUBLIC_URL=https://ipam.example.org   (URL de redirection OIDC stable)
#   IPAM_SECRET_KEY=<secret>      (sinon une clé est générée dans /app/data/secret.key)

WORKDIR /app

# Code applicatif + ressources statiques (les données restent dans le volume).
COPY *.py ./
COPY static/ ./static/

# Utilisateur non-root + répertoire de données. Le chown AVANT la déclaration du
# volume fixe la propriété reprise par un volume nommé au premier montage.
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin pveipam \
    && mkdir -p /app/data \
    && chown -R pveipam:pveipam /app

USER pveipam
VOLUME ["/app/data"]
EXPOSE 8080

# Sonde de vie : la page de connexion répond (stdlib, pas besoin de curl).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('IPAM_PORT','8080')+'/login', timeout=4)" || exit 1

CMD ["python3", "app.py"]
