# Quick Start Guide

## Prerequisites

1. **Python 3.9+** installed
2. **PostgreSQL** database (or use Docker)
3. **MongoDB** (or use Docker) 
4. **AWS Account** with appropriate permissions
5. **Docker & Docker Compose** (optional, recommended)

## Installation Steps

### Option 1: Using Docker (Recommended)

1. **Clone and navigate to the project:**
```bash
cd adaptive-firewall
```

2. **Create `.env` file:**
```bash
cp .env.example .env
# Edit .env with your AWS credentials
```

3. **Start all services:**
```bash
docker-compose up -d
```

4. **Train the ML model:**
```bash
docker-compose exec backend python ml_model/model_trainer.py
```

5. **Access the services:**
   - API: http://localhost:8000
   - API Docs: http://localhost:8000/docs
   - Dashboard: http://localhost:8501

### Option 2: Manual Installation

1. **Install Python dependencies:**
```bash
pip install -r requirements.txt
```

2. **Run setup script:**
```bash
python setup.py
```

3. **Start PostgreSQL and MongoDB** (or use Docker Compose for just databases):
```bash
docker-compose up -d postgres mongodb
```

4. **Train the ML model:**
```bash
python ml_model/model_trainer.py
```

5. **Start the API server:**
```bash
python start.py api
# Or: uvicorn backend.main:app --reload
```

6. **Start the dashboard** (in a new terminal):
```bash
python start.py dashboard
# Or: streamlit run dashboard/streamlit_app.py
```

7. **Start the background worker** (in a new terminal):
```bash
python start.py worker
```

## Configuration

### AWS Setup

1. **Create IAM User/Role** with the following permissions:
   - EC2: DescribeSecurityGroups, AuthorizeSecurityGroupIngress, RevokeSecurityGroupIngress
   - EC2: DescribeNetworkAcls, CreateNetworkAclEntry, DeleteNetworkAclEntry
   - CloudWatch Logs: CreateLogGroup, PutLogEvents, GetLogEvents
   - CloudWatch Metrics: PutMetricData

2. **Configure VPC Flow Logs:**
   - Enable VPC Flow Logs for your VPC
   - Create a CloudWatch Log Group (e.g., `/aws/vpc/flowlogs`)

3. **Update `.env` file:**
```env
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_key
AWS_SECRET_ACCESS_KEY=your_secret
VPC_ID=vpc-xxxxx
SECURITY_GROUP_ID=sg-xxxxx
```

### Database Setup

The system uses:
- **PostgreSQL**: For threats, firewall rules, alerts, and metrics
- **MongoDB**: For detailed flow log storage (optional)

Default connection strings in `.env`:
```env
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=firewall_db
POSTGRES_USER=firewall_user
POSTGRES_PASSWORD=firewall_pass
```

## Usage

### API Endpoints

**Health Check:**
```bash
curl http://localhost:8000/health
```

**Get Threats:**
```bash
curl http://localhost:8000/api/v1/threats
```

**Block an IP:**
```bash
curl -X POST http://localhost:8000/api/v1/firewall/block \
  -H "Content-Type: application/json" \
  -d '{
    "ip_address": "203.0.113.1",
    "port": 443,
    "protocol": "tcp",
    "reason": "Manual block"
  }'
```

**Get Statistics:**
```bash
curl http://localhost:8000/api/v1/monitoring/stats
```

### Dashboard

Access the Streamlit dashboard at `http://localhost:8501`

Features:
- Real-time threat monitoring
- Firewall rule management
- System performance metrics
- Alert notifications

### Background Worker

The worker continuously:
1. Monitors VPC Flow Logs (every 5 minutes)
2. Detects threats using ML model
3. Auto-blocks high-risk threats (if enabled)
4. Cleans up expired firewall rules

## Testing

Run tests:
```bash
pytest
```

Run specific test file:
```bash
pytest tests/test_ml_model.py
```

## Troubleshooting

### Model Not Found Error
Train the model first:
```bash
python ml_model/model_trainer.py
```

### AWS Connection Errors
1. Check your AWS credentials in `.env`
2. Verify IAM permissions
3. Ensure VPC Flow Logs are enabled

### Database Connection Errors
1. Verify PostgreSQL is running
2. Check connection details in `.env`
3. Ensure database exists:
```sql
CREATE DATABASE firewall_db;
```

### Dashboard Not Loading
1. Ensure API is running on port 8000
2. Check API URL in dashboard sidebar
3. Verify CORS settings in `backend/main.py`

## Next Steps

1. **Customize ML Model**: Adjust `ANOMALY_THRESHOLD` in `.env`
2. **Configure Auto-blocking**: Set `AUTO_BLOCK_ENABLED=true`
3. **Set up Alerts**: Integrate with email/Slack notifications
4. **Monitor Performance**: Review metrics in the dashboard
5. **Fine-tune Detection**: Retrain model with production data

## Support

For issues or questions:
- Check the README.md for detailed documentation
- Review API documentation at `/docs` endpoint
- Check logs in CloudWatch Logs

