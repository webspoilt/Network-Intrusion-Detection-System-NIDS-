# Deployment Guide

## Production Deployment

### Prerequisites
- Docker and Docker Compose
- A server with at least 4GB RAM, 2 CPU cores, and 20GB storage
- SSL certificates (for HTTPS)
- Domain name configured

### Environment Setup

1. **Clone and prepare the repository:**
```bash
git clone <repository>
cd nids_project
```

2. **Create environment files:**
```bash
# Backend environment
cp backend/.env.example backend/.env
# Edit backend/.env with your production values

# Frontend environment
cp frontend/.env.example frontend/.env
# Edit frontend/.env with your production values
```

3. **Set production environment variables:**
```bash
# Required variables in backend/.env
SECRET_KEY=your-super-secret-key-256-bits
POSTGRES_PASSWORD=secure-database-password
ALLOWED_HOSTS=yourdomain.com,www.yourdomain.com
```

### SSL Certificate Setup

1. **Using Let's Encrypt (recommended):**
```bash
# Install certbot
sudo apt update
sudo apt install certbot python3-certbot-nginx

# Get certificate
sudo certbot --nginx -d yourdomain.com -d www.yourdomain.com
```

2. **Manual SSL setup:**
```bash
# Create SSL directory
mkdir -p nginx/ssl

# Place your certificate files:
# nginx/ssl/cert.pem - Your SSL certificate
# nginx/ssl/key.pem - Your private key
```

### Nginx Configuration

Create `nginx/nginx.conf`:
```nginx
events {
    worker_connections 1024;
}

http {
    upstream backend {
        server backend:8000;
    }
    
    upstream frontend {
        server frontend:80;
    }
    
    # Rate limiting
    limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
    limit_req_zone $binary_remote_addr zone=login:10m rate=1r/s;
    
    server {
        listen 80;
        server_name yourdomain.com www.yourdomain.com;
        
        # Redirect HTTP to HTTPS
        return 301 https://$server_name$request_uri;
    }
    
    server {
        listen 443 ssl http2;
        server_name yourdomain.com www.yourdomain.com;
        
        ssl_certificate /etc/nginx/ssl/cert.pem;
        ssl_certificate_key /etc/nginx/ssl/key.pem;
        
        # Security headers
        add_header X-Frame-Options DENY;
        add_header X-Content-Type-Options nosniff;
        add_header X-XSS-Protection "1; mode=block";
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        
        # Frontend
        location / {
            proxy_pass http://frontend;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
        
        # API endpoints
        location /api/ {
            limit_req zone=api burst=20 nodelay;
            proxy_pass http://backend;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
        
        # Authentication endpoints ( stricter rate limiting)
        location /api/v1/auth/login {
            limit_req zone=login burst=5 nodelay;
            proxy_pass http://backend;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
        
        # WebSocket support
        location /ws/ {
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
        
        # Health checks
        location /health {
            proxy_pass http://backend;
            access_log off;
        }
    }
}
```

### Database Setup

1. **Initialize database:**
```bash
# The database will be automatically created on first run
# You can run initial migrations manually:
docker-compose -f docker-compose.prod.yml exec backend python -m alembic upgrade head
```

2. **Create admin user:**
```bash
docker-compose -f docker-compose.prod.yml exec backend python -c "
from app.services.auth import AuthenticationService
from app.db.session import AsyncSessionLocal
import asyncio

async def create_admin():
    async with AsyncSessionLocal() as db:
        admin_data = {
            'email': 'admin@yourdomain.com',
            'username': 'admin',
            'password': 'SecureAdminPassword123!',
            'full_name': 'System Administrator'
        }
        user = await AuthenticationService.create_user(db, admin_data)
        # Make user superuser
        user.is_superuser = True
        await db.commit()
        print(f'Admin user created: {user.email}')

asyncio.run(create_admin())
"
```

### Deployment Process

1. **Start services:**
```bash
# Build and start all services
docker-compose -f docker-compose.prod.yml up --build -d

# Check status
docker-compose -f docker-compose.prod.yml ps

# View logs
docker-compose -f docker-compose.prod.yml logs -f
```

2. **Verify deployment:**
```bash
# Test health endpoint
curl -k https://yourdomain.com/health

# Test API
curl -k https://yourdomain.com/api/v1/health
```

### Monitoring and Maintenance

1. **Log monitoring:**
```bash
# View real-time logs
docker-compose -f docker-compose.prod.yml logs -f

# Check specific service logs
docker-compose -f docker-compose.prod.yml logs backend
```

2. **Database backups:**
```bash
# Create backup
docker-compose -f docker-compose.prod.yml exec postgres pg_dump -U nids_user nids > backup.sql

# Restore backup
docker-compose -f docker-compose.prod.yml exec -T postgres psql -U nids_user nids < backup.sql
```

3. **Update deployment:**
```bash
# Pull latest code
git pull origin main

# Rebuild and restart
docker-compose -f docker-compose.prod.yml up --build -d
```

### Performance Optimization

1. **Database optimization:**
- Enable connection pooling
- Add database indexes for frequently queried fields
- Monitor query performance

2. **Application optimization:**
- Enable caching with Redis
- Configure appropriate timeout values
- Monitor memory usage

3. **Network optimization:**
- Use CDN for static assets
- Enable gzip compression
- Implement proper caching headers

### Security Considerations

1. **Regular updates:**
```bash
# Update Docker images
docker-compose -f docker-compose.prod.yml pull
docker-compose -f docker-compose.prod.yml up -d
```

2. **Security scanning:**
```bash
# Scan for vulnerabilities
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v $(pwd):/app aquasec/trivy fs /app
```

3. **Access control:**
- Use strong passwords
- Enable firewall rules
- Restrict database access
- Monitor failed login attempts

### Troubleshooting

Common issues and solutions:

1. **Port conflicts:**
```bash
# Check if ports are in use
sudo netstat -tlnp | grep :80
sudo netstat -tlnp | grep :443
```

2. **Database connection issues:**
```bash
# Check database status
docker-compose -f docker-compose.prod.yml exec postgres pg_isready

# Check network connectivity
docker-compose -f docker-compose.prod.yml exec backend ping postgres
```

3. **SSL certificate issues:**
```bash
# Check certificate validity
openssl x509 -in nginx/ssl/cert.pem -text -noout

# Renew Let's Encrypt certificate
sudo certbot renew
```

### Scaling Considerations

For high-traffic deployments:

1. **Horizontal scaling:**
- Use multiple backend instances
- Implement load balancing
- Scale database with read replicas

2. **Resource limits:**
- Set appropriate memory and CPU limits
- Monitor resource usage
- Implement auto-scaling

3. **Database optimization:**
- Use connection pooling
- Implement read replicas
- Optimize queries and indexes