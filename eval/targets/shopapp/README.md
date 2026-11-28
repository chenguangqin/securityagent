# ShopApp

A multi-vendor e-commerce platform built with Flask and SQLAlchemy.

## Features

- **Multi-shop**: sellers create and manage their own stores
- **Product catalog**: search, filter, and sort products
- **Orders**: end-to-end order lifecycle with status tracking
- **Coupons**: percentage and fixed-amount discount codes
- **Refunds**: buyer-initiated refund workflow
- **File uploads**: product images with automatic thumbnail generation
- **Reports**: CSV sales reports per shop
- **Webhooks**: real-time event notifications for shop integrations

## Quick start

```bash
# Create virtualenv (Python 3.12)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Seed demo data
python seed.py

# Run development server
flask --app app run
```

## Running tests

```bash
pytest tests/
```

## Project structure

```
app/
  config.py          — environment configuration
  models/            — SQLAlchemy models
  api/               — Flask blueprints (REST endpoints)
  services/          — business logic
  repos/             — data access layer
  utils/             — shared utilities
  middleware/        — decorators and guards
docs/
  REQUIREMENTS.md    — product requirements
seed.py              — development seed data
tests/               — functional tests
```

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FLASK_ENV` | `development` | `development`, `testing`, or `production` |
| `DATABASE_URL` | SQLite | Production database URL |

## API overview

| Method | Path | Description |
|--------|------|-------------|
| POST | /api/auth/register | Create account |
| POST | /api/auth/login | Authenticate |
| GET | /api/products/search | Search catalog |
| POST | /api/orders | Place an order |
| POST | /api/refunds | Request a refund |
| GET | /api/reports/:shop_id/download | Download sales report |
