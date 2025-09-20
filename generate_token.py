import jwt
from datetime import datetime, timedelta

JWT_SECRET = "dev-secret-change-me"

payload = {
    "serviceName": "project-management-service",
    "serviceId": "1",
    "exp": datetime.utcnow() + timedelta(hours=1)
}

token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
print(token)
