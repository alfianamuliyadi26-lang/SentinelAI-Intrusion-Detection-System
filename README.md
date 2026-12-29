# SentinelAI – AI-Based Intrusion Detection and Response System

**SentinelAI** is an AI-based Intrusion Detection and Response System developed using the Random Forest machine learning algorithm and the CIC-IDS2017 dataset.

The system is designed to identify suspicious network traffic, generate security alerts, record detection events, and simulate automated incident response through a FastAPI-based application.

## 1. Project Overview

SentinelAI integrates machine learning and security monitoring capabilities into a lightweight intrusion detection and response prototype.

The project focuses on:

- Network intrusion detection using Random Forest.
- Automated prediction through a REST API.
- Security alert generation and logging.
- SIEM-style security event monitoring.
- SOAR-style automated response simulation.
- Mean Time to Detect (MTTD) measurement.
- SOAR response duration measurement.

## 2. System Features

### AI-Based Intrusion Detection
Uses a trained Random Forest model to classify network traffic based on extracted features.

### FastAPI Prediction API
Provides an API interface for submitting network traffic features and receiving prediction results.

### Alert Logging
Records detected security events in CSV format for monitoring and analysis.

### SIEM Simulation
Collects and organizes security alerts to support security event monitoring.

### SOAR Simulation
Simulates automated incident response actions based on detected security events.

### Performance Monitoring
Records:
- Mean Time to Detect (MTTD).
- SOAR response duration.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Random Forest | Machine learning classification |
| Scikit-learn | Model training and machine learning |
| FastAPI | REST API framework |
| Uvicorn | API server |
| NumPy | Numerical processing |
| Pandas | Data processing |
| Joblib | Model serialization |
| CIC-IDS2017 | Network intrusion detection dataset |

## 4. Project Structure

```text
SentinelAI-Intrusion-Detection-System/
│
├── src/
│   └── main.py
│
├── models/
│   ├── sentinelai_random_forest.pkl
│   └── sentinelai_features.json
│
├── logs/
│   └── sentinelai_alerts.csv
│
├── evaluation/
│   ├── classification_report.csv
│   ├── confusion_matrix.png
│   ├── evaluation_metrics.csv
│   └── evaluation_summary.txt
│
├── requirements.txt
└── README.md
```

## 5. Installation

### Prerequisites

- Python 3.10 or compatible version.
- pip package manager.

### Step 1: Clone the Repository

```bash
git clone https://github.com/alfianamulyadi26-lang/SentinelAI-Intrusion-Detection-System.git
cd SentinelAI-Intrusion-Detection-System
```

### Step 2: Create a Virtual Environment

```bash
python -m venv venv
```

Activate the environment on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

## 6. Running the Application

Run the FastAPI application from the project root directory:

```bash
uvicorn src.main:app --reload
```

The API server will be available at:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

## 7. Evaluation

Model evaluation results are provided in the `evaluation/` directory, including:

- Classification report.
- Confusion matrix.
- Evaluation metrics.
- Evaluation summary.

## 8. Security Monitoring and Response

SentinelAI integrates SIEM-style monitoring and SOAR-style response simulation.

The system records security alerts and measures detection and response durations to support performance analysis.

The SOAR component is a simulation and does not represent a production-grade automated response platform.

## 9. Dataset

The machine learning model was trained using the CIC-IDS2017 dataset.

The dataset is not included in this repository.

## 10. Project Scope

SentinelAI is developed as an academic cybersecurity project to demonstrate the integration of machine learning-based intrusion detection, API services, security alert logging, SIEM monitoring, SOAR response simulation, and performance measurement.

**Project:** SentinelAI – AI-Based Intrusion Detection and Response System  
**Repository:** SentinelAI-Intrusion-Detection-System
## 11. Demonstration Video

Watch the SentinelAI system demonstration:

[SentinelAI Demonstration Video](demo/Video%20Demonstrasi%20.mp4)
