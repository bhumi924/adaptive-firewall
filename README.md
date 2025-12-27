# AI-Based Adaptive Firewall System for Healthcare Cloud

An intelligent, adaptive firewall system that uses AI/ML to detect and mitigate threats in healthcare cloud environments. The system automatically updates firewall rules in real-time based on detected anomalies and protects sensitive healthcare data (EMR, lab records, IoT device logs).

## Features

- 🤖 **AI-Powered Threat Detection**: Machine learning models to detect abnormal/malicious traffic patterns
- 🔄 **Real-Time Firewall Updates**: Automatically updates AWS Security Groups based on detected threats
- 🏥 **Healthcare Data Protection**: Specifically designed to protect EMR, lab records, and IoT device logs
- 📊 **Monitoring Dashboard**: Real-time dashboard with alerts, blocked threats, and firewall actions
- 📈 **Performance Metrics**: Tracks detection accuracy, response speed, and reduction in risky traffic

## Architecture

```
┌─────────────────┐
│   Streamlit     │  Monitoring Dashboard
│    Dashboard    │
└────────┬────────┘
         │
┌────────▼────────┐
│   FastAPI       │  REST API Backend
│   Backend       │
└────────┬────────┘
         │
    ┌────┴────┐
    │         │
┌───▼───┐ ┌──▼────────┐
│  ML   │ │   AWS     │
│ Model │ │Integration│
└───────┘ └───────────┘
    │         │
    │    ┌────▼─────┐
    │    │VPC Flow  │
    │    │  Logs    │
    └────┴──────────┘
```

## Tech Stack

- **ML/AI**: Python, scikit-learn, NumPy, Pandas
- **Cloud**: AWS (EC2, VPC Flow Logs, CloudWatch, Security Groups, IAM)
- **Backend**: FastAPI, SQLAlchemy
- **Dashboard**: Streamlit, Plotly
- **Database**: PostgreSQL, MongoDB
- **DevOps**: Docker, Docker Compose

## Setup Instructions

### Prerequisites

- Python 3.9+
- Docker and Docker Compose
- AWS Account with appropriate permissions
- PostgreSQL and MongoDB (or use Docker Compose)

### Installation

1. **Clone the repository**
```bash
git clone <repository-url>
cd adaptive-firewall
```

2. **Set up environment variables**
```bash
cp .env.example .env
# Edit .env with your AWS credentials and configuration
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Start services with Docker Compose**
```bash
docker-compose up -d
```

5. **Train the ML model** (first time setup)
```bash
python ml_model/model_trainer.py
```

6. **Start the backend API**
```bash
cd backend
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

7. **Start the dashboard** (in a new terminal)
```bash
streamlit run dashboard/streamlit_app.py
```

## Usage

### API Endpoints

- `GET /api/v1/threats` - List detected threats
- `GET /api/v1/threats/{threat_id}` - Get threat details
- `POST /api/v1/firewall/block` - Manually block an IP
- `GET /api/v1/firewall/rules` - List firewall rules
- `GET /api/v1/monitoring/stats` - Get system statistics
- `GET /api/v1/monitoring/alerts` - Get recent alerts

### Dashboard

Access the Streamlit dashboard at `http://localhost:8501`

The dashboard provides:
- Real-time threat alerts
- Network traffic visualization
- Firewall rule management
- System performance metrics
- Historical threat analysis

## Configuration

Key configuration options in `.env`:

- `ANOMALY_THRESHOLD`: Sensitivity of threat detection (0.0-1.0)
- `AUTO_BLOCK_ENABLED`: Enable/disable automatic IP blocking
- `BLOCK_DURATION_HOURS`: How long to block detected threats

## Security Considerations

- All AWS credentials should be stored securely (use AWS IAM roles when possible)
- Healthcare data compliance (HIPAA considerations)
- Encrypted connections for all database communications
- Regular security audits of firewall rules

## Performance Metrics

The system tracks:
- **Detection Accuracy**: True positive rate of threat detection
- **Response Speed**: Time from threat detection to firewall rule update
- **Risk Reduction**: Percentage reduction in risky traffic after blocking

## License

MIT License

## Contributing

Contributions are welcome! Please read the contributing guidelines first.

