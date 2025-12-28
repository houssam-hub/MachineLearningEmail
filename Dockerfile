FROM python:3.11-slim

# dossier de travail
WORKDIR /app

# dépendances système (sécurité)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
 && rm -rf /var/lib/apt/lists/*

# installer les dépendances python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# copier tout le projet
COPY . .

# port exposé
EXPOSE 5000

# variables d'environnement
ENV PORT=5000
ENV PYTHONUNBUFFERED=1

# lancement serveur PROD
CMD ["gunicorn", "-b", "0.0.0.0:5000", "agent:app"]
