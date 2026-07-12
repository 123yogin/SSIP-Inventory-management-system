# SSIP Inventory Management System

A Flask web application for managing coal stock and mine operations —
inventory, procurement, deliveries, transport, hazard management, and
stock-level prediction — with a companion data-analysis notebook.

## Features

- **Inventory & stock levels** with stock-history tracking
- **Procurement, deliveries, and contracts** management
- **Transport management** and **hazard management**
- **Prediction** view for stock/analytics, backed by the analysis in `final.ipynb`
- **Weather** and **calendar** views, alerts, and reports
- **User authentication** (register/login, forgot-password) and profiles
- System settings

## Tech stack

- Python + Flask (server-rendered with Jinja templates)
- Flask-SQLAlchemy, Flask-Login, Flask-WTF
- Jupyter notebook (`final.ipynb`) + dataset (`enhanced_coal_dataset.csv`) for analysis

## Getting started

```bash
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py        # http://localhost:5000
```

## Project structure

```
app.py, config.py, routes.py, models.py, forms.py
templates/   dashboard, inventory, stocklevel, stock_history, procurment,
             deliveries, contracts, transport_management, hazard_management,
             prediction, weather, calendar, report, auth pages
static/      styles + JS
final.ipynb  data analysis · enhanced_coal_dataset.csv  dataset
```
