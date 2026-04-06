# Network Intrusion Detection System (NIDS)

A real-time network intrusion detection system built with Python, Scapy,
and Machine Learning. Trained on the CICIDS2017 dataset with 99.99% accuracy.

## Features
- Live packet capture using Scapy and Npcap
- Random Forest ML model trained on 4.2M network flows
- Detects 27 attack types including DDoS, Botnet, SQL Injection, XSS
- Real-time web dashboard with Chart.js visualizations
- SQLite alert logging with live feed
- Flask REST API

## Tech Stack
- Python 3.13
- Scapy (packet capture)
- Scikit-learn (Random Forest classifier)
- Flask (web dashboard)
- SQLite (alert storage)
- Chart.js (real-time visualizations)

## Dataset
CICIDS2017 - Canadian Institute for Cybersecurity
- 4.2 million network flow records
- 27 modern attack categories
- 99.99% model accuracy on test set

## Setup

pip install -r requirement.txt
python app/model.py
python run.py

## Usage
1. Run VS Code or terminal as Administrator
2. Open http://localhost:5000
3. Click Start Capture
4. Browse the web to generate traffic
5. Monitor live alerts in real time

## Project Structure
nids/
  app/
    capture.py      # Scapy packet sniffer
    features.py     # Feature extraction
    model.py        # ML model training and prediction
    dashboard.py    # Flask web server
  db/
    database.py     # SQLite operations
  templates/
    index.html      # Dashboard UI
  data/
    model.pkl       # Trained model
  run.py            # Entry point