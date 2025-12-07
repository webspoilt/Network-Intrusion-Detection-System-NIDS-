<div align="center">

# Network Intrusion Detection System (NIDS)

<img src="https://img.shields.io/badge/FastAPI-0.104-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI"/>
<img src="https://img.shields.io/badge/React-18.2-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React"/>
<img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
<img src="https://img.shields.io/badge/Scapy-2.5-4B8BBE?style=for-the-badge&logo=python&logoColor=white" alt="Scapy"/>
<img src="https://img.shields.io/badge/ML-Scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white" alt="Scikit-learn"/>
<img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License"/>

<br/>

**A comprehensive, ML-powered network intrusion detection system with real-time monitoring, anomaly detection, and an interactive dashboard.**

[Features](#-features) | [Quick Start](#-quick-start) | [API Docs](#-api-documentation) | [Architecture](#-architecture) | [Contributing](#-contributing)

</div>

---

## Table of Contents

- [About The Project](#about-the-project)
- [Features](#-features)
- [Tech Stack](#-tech-stack)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Project Structure](#-project-structure)
- [Environment Variables](#-environment-variables)
- [API Documentation](#-api-documentation)
- [WebSocket API](#-websocket-api)
- [Machine Learning](#-machine-learning)
- [Security](#-security)
- [Deployment](#-deployment)
- [Testing](#-testing)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)

---

## About The Project

**NIDS** (Network Intrusion Detection System) is a powerful, enterprise-ready network security monitoring solution that combines real-time packet capture with machine learning-powered anomaly detection. Built with a modern Python/React stack, it provides security teams with the tools they need to detect, analyze, and respond to network threats.

### Who Is This For?

| User Type | Use Case |
|-----------|----------|
| **Security Analysts** | Monitor network traffic, investigate alerts, analyze anomalies |
| **SOC Teams** | Real-time threat detection and incident response |
| **Network Administrators** | Network visibility and traffic analysis |
| **DevOps Engineers** | Integrate network monitoring into CI/CD pipelines |
| **Researchers** | Study network patterns and develop ML detection models |

### Why NIDS?

- **Real-Time Detection** - Capture and analyze packets in real-time with sub-second latency
- **ML-Powered** - Isolation Forest algorithm detects anomalies with high accuracy
- **Comprehensive Dashboard** - Visualize network traffic, alerts, and trends
- **Production Ready** - Docker deployment with Gunicorn and Nginx
- **Extensible** - Easy to add custom detection rules and ML models
- **Open Source** - Fully customizable and auditable

---

## Features

### Core Detection Features

| Feature | Description | Status |
|---------|-------------|--------|
| **Real-time Packet Capture** | Live network traffic monitoring using Scapy | Implemented |
| **ML Anomaly Detection** | Isolation Forest-based detection of network anomalies | Implemented |
| **Protocol Analysis** | Deep inspection of TCP, UDP, ICMP protocols | Implemented |
| **Multi-Interface Support** | Monitor multiple network interfaces simultaneously | Implemented |
| **PCAP Export** | Export captured traffic to PCAP format for analysis | Implemented |
| **Traffic Statistics** | Comprehensive traffic analytics and metrics | Implemented |

### Alert Management

| Feature | Description | Status |
|---------|-------------|--------|
| **Alert Dashboard** | Centralized view of all security alerts | Implemented |
| **Severity Levels** | Critical, High, Medium, Low classification | Implemented |
| **Alert Workflow** | New -> Acknowledged -> Investigating -> Resolved | Implemented |
| **Alert Assignment** | Assign alerts to team members | Implemented |
| **Evidence Collection** | Attach evidence and notes to alerts | Implemented |
| **Alert Statistics** | Analytics on alert trends and sources | Implemented |

### Real-Time Features

| Feature | Description | Status |
|---------|-------------|--------|
| **WebSocket Updates** | Real-time dashboard updates | Implemented |
| **Live Traffic Feed** | Streaming traffic data visualization | Implemented |
| **Instant Alerts** | Push notifications for new threats | Implemented |
| **Heartbeat Monitoring** | Connection health monitoring | Implemented |
| **Channel Subscriptions** | Subscribe to specific event types | Implemented |

### Security Features

| Feature | Description | Status |
|---------|-------------|--------|
| **JWT Authentication** | Secure token-based authentication | Implemented |
| **Rate Limiting** | Protection against API abuse | Implemented |
| **IP Blocking** | Block malicious IP addresses | Implemented |
| **Security Headers** | XSS, CSRF, and clickjacking protection | Implemented |
| **Input Validation** | Comprehensive request validation | Implemented |
| **Audit Logging** | Full activity logging | Implemented |

---

## Tech Stack

### Backend

| Technology | Purpose | Version |
|------------|---------|---------|
| **FastAPI** | Modern async web framework | 0.104.1 |
| **Python** | Programming language | 3.9+ |
| **Scapy** | Network packet manipulation | 2.5.0 |
| **Scikit-learn** | Machine learning library | 1.3.2 |
| **SQLAlchemy** | Async ORM with PostgreSQL | 2.0.23 |
| **Pydantic** | Data validation | 2.5.0 |
| **python-jose** | JWT token handling | 3.3.0 |
| **Structlog** | Structured logging | 23.2.0 |
| **Prometheus Client** | Metrics exposition | 0.19.0 |

### Frontend

| Technology | Purpose | Version |
|------------|---------|---------|
| **React** | UI component library | 18.2.0 |
| **TypeScript** | Type-safe JavaScript | 4.9.5 |
| **Material-UI** | Component library | 5.11.10 |
| **Chart.js** | Data visualization | 4.2.1 |
| **React Query** | Server state management | 3.39.3 |
| **Socket.io** | WebSocket client | 4.6.1 |
| **Axios** | HTTP client | 1.3.4 |

### Infrastructure

| Technology | Purpose |
|------------|---------|
| **Docker** | Containerization |
| **Docker Compose** | Multi-container orchestration |
| **PostgreSQL** | Primary database |
| **Redis** | Caching and sessions |
| **Nginx** | Reverse proxy and static files |

---

## Architecture

### System Overview

```
                                    +----------------------------------+
                                    |         LOAD BALANCER            |
                                    |           (Nginx)                |
                                    +----------------+-----------------+
                                                     |
                    +--------------------------------+--------------------------------+
                    |                                |                                |
                    v                                v                                v
        +-------------------+            +-------------------+            +-------------------+
        |    FRONTEND       |            |    FRONTEND       |            |    FRONTEND       |
        |   (React App)     |            |   (React App)     |            |   (React App)     |
        +--------+----------+            +--------+----------+            +--------+----------+
                 |                                |                                |
                 +--------------------------------+--------------------------------+
                                                  |
                              +-------------------+-------------------+
                              |                                       |
                              v                                       v
                +-----------------------------+       +-----------------------------+
                |      REST API (HTTP)        |       |    WebSocket Server         |
                |      FastAPI Backend        |       |    Real-time Updates        |
                +-------------+---------------+       +-------------+---------------+
                              |                                     |
                              +------------------+------------------+
                                                 |
                +----------------+---------------+---------------+----------------+
                |                |               |               |                |
                v                v               v               v                v
      +-----------------+ +-----------------+ +-----------------+ +-----------------+
      |  AUTH SERVICE   | |   ML SERVICE    | | PACKET CAPTURE  | |  ALERT SERVICE  |
      |                 | |                 | |                 | |                 |
      | - JWT Auth      | | - Anomaly Det.  | | - Scapy Sniff   | | - Alert CRUD    |
      | - User Mgmt     | | - Model Train   | | - Protocol Parse| | - Notifications |
      | - Sessions      | | - Feature Eng.  | | - PCAP Export   | | - Workflow      |
      +--------+--------+ +--------+--------+ +--------+--------+ +--------+--------+
               |                   |                   |                   |
               +-------------------+-------------------+-------------------+
                                                 |
                        +------------------------+------------------------+
                        |                        |                        |
                        v                        v                        v
              +-----------------+      +-----------------+      +-----------------+
              |   POSTGRESQL    |      |     REDIS       |      |   FILE STORAGE  |
              |   (Primary DB)  |      |    (Cache)      |      |   (PCAP/Logs)   |
              +-----------------+      +-----------------+      +-----------------+
```

---

## Quick Start

### Prerequisites

| Requirement | Minimum Version | Check Command |
|-------------|-----------------|---------------|
| Docker | 20.0.0 | `docker --version` |
| Docker Compose | 2.0.0 | `docker-compose --version` |
| Python (for local dev) | 3.9+ | `python --version` |
| Node.js (for local dev) | 16+ | `node --version` |

### Installation

#### Step 1: Clone the Repository

```bash
git clone https://github.com/your-username/nids-project.git
cd nids-project
```

#### Step 2: Set Up Environment Variables

```bash
# Backend configuration
cp backend/.env.example backend/.env

# Frontend configuration
cp frontend/.env.example frontend/.env
```

#### Step 3: Start with Docker (Recommended)

```bash
# Development mode
docker-compose up -d

# View logs
docker-compose logs -f

# Production mode
docker-compose -f docker-compose.prod.yml up -d
```

#### Step 4: Access the Application

| Service | URL |
|---------|-----|
| Frontend Dashboard | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| Health Check | http://localhost:8000/health |

### Manual Development Setup

#### Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Start development server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

#### Frontend Setup

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm start
```

---

## Project Structure

```
nids-project/
|
+-- backend/                          # FastAPI Backend Application
|   +-- app/
|   |   +-- api/v1/                   # API endpoints
|   |   +-- core/                     # Core modules (config, security, middleware)
|   |   +-- db/                       # Database session management
|   |   +-- models/                   # SQLAlchemy models
|   |   +-- schemas/                  # Pydantic schemas
|   |   +-- services/                 # Business logic services
|   |   +-- main.py                   # Application entry point
|   +-- requirements.txt              # Python dependencies
|   +-- Dockerfile                    # Backend Docker configuration
|
+-- frontend/                         # React Frontend Application
|   +-- src/
|   |   +-- components/               # React components
|   |   +-- contexts/                 # React contexts
|   |   +-- services/                 # API services
|   |   +-- types/                    # TypeScript types
|   +-- package.json                  # Node dependencies
|   +-- Dockerfile                    # Frontend Docker configuration
|
+-- docs/                             # Documentation
+-- docker-compose.yml                # Development Docker config
+-- docker-compose.prod.yml           # Production Docker config
+-- README.md                         # This file
```

---

## Environment Variables

### Backend Configuration

```bash
# APPLICATION
SECRET_KEY=your-super-secret-key-change-this
ENVIRONMENT=development
DEBUG=true

# DATABASE
DATABASE_URL=postgresql+asyncpg://nids_user:nids_password@postgres:5432/nids

# REDIS
REDIS_URL=redis://redis:6379

# SECURITY
ACCESS_TOKEN_EXPIRE_MINUTES=30
REFRESH_TOKEN_EXPIRE_DAYS=30

# MACHINE LEARNING
MODEL_PATH=./ml_models/anomaly_model.pkl
ANOMALY_THRESHOLD=0.7

# RATE LIMITING
RATE_LIMIT_REQUESTS=100
RATE_LIMIT_WINDOW=60
```

---

## API Documentation

### Base URL

```
Development: http://localhost:8000/api/v1
Production:  https://your-domain.com/api/v1
```

### Authentication Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/auth/register` | Register a new user | No |
| `POST` | `/auth/login` | Login and get tokens | No |
| `POST` | `/auth/refresh` | Refresh access token | Yes |
| `GET` | `/auth/me` | Get current user | Yes |
| `PUT` | `/auth/me` | Update current user | Yes |

### Traffic Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `GET` | `/traffic` | List traffic logs | Yes |
| `GET` | `/traffic/stats` | Get traffic statistics | Yes |
| `GET` | `/traffic/timeline` | Get traffic timeline | Yes |
| `POST` | `/traffic/export/pcap` | Export to PCAP | Yes |

### Alert Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `GET` | `/alerts` | List alerts | Yes |
| `GET` | `/alerts/summary` | Get alert summary | Yes |
| `POST` | `/alerts` | Create new alert | Yes |
| `PATCH` | `/alerts/{id}` | Update alert | Yes |
| `POST` | `/alerts/{id}/acknowledge` | Acknowledge alert | Yes |
| `POST` | `/alerts/{id}/resolve` | Resolve alert | Yes |

### ML Analysis Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `GET` | `/ml/models` | Get model information | Yes |
| `POST` | `/ml/detect` | Detect anomaly | Yes |
| `POST` | `/ml/batch-detect` | Batch detection | Yes |
| `POST` | `/ml/retrain` | Retrain model | Admin |

---

## WebSocket API

### Connection

```
ws://localhost:8000/api/v1/realtime/ws?token=YOUR_JWT&channels=traffic,alerts
```

### Channels

| Channel | Description |
|---------|-------------|
| `traffic` | Real-time traffic updates |
| `alerts` | Security alert notifications |
| `logs` | System log entries |
| `stats` | Statistics updates |
| `ml` | ML analysis results |
| `all` | All events (default) |

---

## Machine Learning

### Anomaly Detection Model

| Parameter | Value | Description |
|-----------|-------|-------------|
| Algorithm | Isolation Forest | Unsupervised anomaly detection |
| Contamination | 0.1 | Expected anomaly ratio |
| Features | 9 | Input feature count |

### Features Used

- `packet_size` - Size of the packet in bytes
- `payload_size` - Size of the payload
- `src_port` - Source port number
- `dst_port` - Destination port number
- `protocol` - Protocol type (TCP/UDP/ICMP)
- `hour` - Hour of the day
- `day_of_week` - Day of week
- `is_weekend` - Weekend indicator
- `is_business_hours` - Business hours indicator

### Anomaly Types Detected

| Type | Description |
|------|-------------|
| `ddos` | Distributed Denial of Service patterns |
| `port_scan` | Port scanning activity |
| `icmp_anomaly` | Unusual ICMP traffic |
| `suspicious_traffic` | General anomalous patterns |

---

## Security

### Authentication

- **JWT Tokens**: Secure token-based authentication
- **Password Hashing**: bcrypt with salt
- **Token Refresh**: Automatic token refresh mechanism

### Rate Limiting

| Setting | Default |
|---------|---------|
| Requests per window | 100 |
| Window size | 60 seconds |

### Security Headers

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Strict-Transport-Security: max-age=31536000`

---

## Deployment

### Docker Production Deployment

```bash
# Build and start production containers
docker-compose -f docker-compose.prod.yml up -d --build

# Scale API instances
docker-compose -f docker-compose.prod.yml up -d --scale backend=3
```

### Health Checks

| Endpoint | Purpose |
|----------|---------|
| `/health` | Basic health check |
| `/api/v1/health/` | Detailed health status |
| `/api/v1/health/readiness` | Kubernetes readiness |
| `/api/v1/health/liveness` | Kubernetes liveness |

---

## Testing

```bash
# Backend tests
cd backend
pytest --cov=app --cov-report=html

# Frontend tests
cd frontend
npm test -- --coverage
```

---

## Roadmap

### Version 1.0 (Current)

- [x] Real-time packet capture with Scapy
- [x] ML-based anomaly detection
- [x] JWT authentication
- [x] Alert management system
- [x] WebSocket real-time updates
- [x] PCAP export functionality
- [x] Rate limiting and security middleware

### Version 1.1 (Planned)

- [ ] Custom detection rules engine
- [ ] Email/Slack notifications
- [ ] Advanced ML models
- [ ] GeoIP location tracking

### Version 2.0 (Future)

- [ ] Distributed capture agents
- [ ] Threat intelligence integration
- [ ] SIEM integration
- [ ] Automated response actions

---

## Contributing

1. **Fork** the repository
2. **Clone** your fork: `git clone https://github.com/YOUR_USERNAME/nids-project.git`
3. **Create** a feature branch: `git checkout -b feature/amazing-feature`
4. **Make** your changes
5. **Test** your changes: `pytest` / `npm test`
6. **Commit** your changes: `git commit -m "feat: add amazing feature"`
7. **Push** to your fork: `git push origin feature/amazing-feature`
8. **Open** a Pull Request

### Commit Convention

| Type | Description |
|------|-------------|
| `feat` | New feature |
| `fix` | Bug fix |
| `docs` | Documentation changes |
| `refactor` | Code refactoring |
| `test` | Adding tests |

---

## License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

<div align="center">

**Built with security in mind for network defenders everywhere**

</div>
