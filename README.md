# Rental Manager (FastAPI + Postgres)

## Run locally
    pip install -r requirements.txt
    export DATABASE_URL=postgresql://user:pass@localhost:5432/rental
    export SECRET_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
    uvicorn app.main:app --reload
Open http://localhost:8000. The first visit creates the owner account.

## Deploy on Railway
1. Push this folder to a GitHub repo, then New Project > Deploy from GitHub.
2. Add a PostgreSQL database to the project; Railway sets DATABASE_URL for you
   (reference it in the web service variables: ${{Postgres.DATABASE_URL}}).
3. Add variable SECRET_KEY (long random string).
4. Generate a public domain, open it, create the owner account.
Tables are created automatically on startup.
