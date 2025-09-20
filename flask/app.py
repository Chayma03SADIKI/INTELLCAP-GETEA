import os
import uuid
import errno
import jwt
from flask import Flask, request, jsonify
from pymongo import MongoClient
from werkzeug.utils import secure_filename
from datetime import datetime as dt

# Config via env
MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
REGISTRY_DB_NAME = os.getenv("REGISTRY_DB", "registry-service")
GETEA_DB_NAME = os.getenv("GETEA_DB", "getea-service")
GETEA_REPOS_PATH = os.getenv("GETEA_REPOS_PATH", "/opt/getea/repos")
JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")

app = Flask(__name__)

# Mongo connection
client = MongoClient(MONGO_URI)
registry_db = client[REGISTRY_DB_NAME]
getea_db = client[GETEA_DB_NAME]
repos_coll = getea_db["repos"]
logs_coll = getea_db["logs"]
auth_coll = registry_db["auth"]

def ensure_dir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as e:
        if e.errno != errno.EEXIST:
            raise

def init_setup():
    # 1) Create repo with ID=10 if not exists
    repo = repos_coll.find_one({"repoId": 10})
    repo_path = os.path.join(GETEA_REPOS_PATH, "cvs-service-repo")
    if not repo:
        ensure_dir(repo_path)
        repos_coll.insert_one({
            "repoId": 10,
            "name": "cvs-service-repo",
            "path": repo_path,
            "createdAt": dt.utcnow()
        })
        print("Created repo cvs-service-repo (ID=10)")

    # 2) Ensure registry.auth contains initial rules (if not present, insert)
    svc_auth = auth_coll.find_one({"service": "getea-service"})
    if not svc_auth:
        rules = {
            "cvs-service": {
                "/repo": ["GET", "PUT"],
                "/repo/files": ["*"],
                "/repo/dir": ["*"]
            },
            "project-management-service": {
                "/repo": ["*"],
                "/repo/files": ["*"],
                "/repo/dir": ["*"]
            }
        }
        auth_coll.insert_one({
            "service": "getea-service",
            "rules": rules,
            "createdAt": dt.utcnow()
        })
        print("Inserted initial registry-service.auth rules")

# Initialise directement au démarrage
init_setup()

# Token helpers
def decode_token_from_header():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1]
    else:
        token = request.headers.get("X-Service-Token") or request.args.get("authAccessServiceToken")
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except Exception as e:
        print("Token decode error:", e)
        return None

def has_permission(caller_service_name, path, method):
    doc = auth_coll.find_one({"service": "getea-service"})
    if not doc:
        return False
    rules = doc.get("rules", {})
    svc_rules = rules.get(caller_service_name)
    if not svc_rules:
        return False
    allowed = svc_rules.get(path)
    if not allowed and path.startswith("/repo"):
        allowed = svc_rules.get("/repo")
    if not allowed:
        return False
    return ("*" in allowed) or (method in allowed)

def log_action(action, serviceName, serviceId, method):
    entry = {
        "logId": str(uuid.uuid4()),
        "logType": [method],
        "action": action,
        "serviceName": serviceName,
        "serviceId": serviceId,
        "timestamp": dt.utcnow()
    }
    logs_coll.insert_one(entry)

# Routes
@app.route("/repo", methods=["GET"])
def list_repos():
    token = decode_token_from_header()
    caller = token.get("serviceName") if token else "anonymous"
    if not has_permission(caller, "/repo", "GET"):
        return jsonify({"error": "forbidden"}), 403
    repos = list(repos_coll.find({}, {"_id": 0}))
    return jsonify({"repos": repos})

@app.route("/repo/<int:repo_id>", methods=["GET"])
def get_repo(repo_id):
    token = decode_token_from_header()
    caller = token.get("serviceName") if token else "anonymous"
    if not has_permission(caller, "/repo", "GET"):
        return jsonify({"error": "forbidden"}), 403
    repo = repos_coll.find_one({"repoId": repo_id}, {"_id": 0})
    if not repo:
        return jsonify({"error": "not found"}), 404
    return jsonify(repo)

@app.route("/repo/<int:repo_id>/files", methods=["GET","POST","DELETE"])
def repo_files(repo_id):
    token = decode_token_from_header()
    if not token:
        return jsonify({"error":"invalid token"}), 401
    caller = token.get("serviceName", "unknown")
    method = request.method
    if not has_permission(caller, "/repo/files", method):
        return jsonify({"error":"forbidden"}), 403

    repo = repos_coll.find_one({"repoId": repo_id})
    if not repo:
        return jsonify({"error":"repo not found"}), 404
    repo_path = repo["path"]
    ensure_dir(repo_path)

    if method == "GET":
        files = []
        for root, dirs, filenames in os.walk(repo_path):
            rel_root = os.path.relpath(root, repo_path)
            for f in filenames:
                files.append(os.path.join(rel_root, f))
        log_action(f"Listed files in repo {repo_id}", caller, token.get("serviceId"), "GET")
        return jsonify({"files": files})

    if method == "POST":
        if "file" not in request.files:
            return jsonify({"error":"no file part"}), 400
        file = request.files["file"]
        filename = secure_filename(file.filename)
        target = os.path.join(repo_path, filename)
        file.save(target)
        log_action(f"Added file {filename} into repo {repo_id}", caller, token.get("serviceId"), "POST")
        return jsonify({"ok": True, "path": target})

    if method == "DELETE":
        filename = request.args.get("filename")
        if not filename:
            return jsonify({"error":"filename required"}), 400
        target = os.path.join(repo_path, secure_filename(filename))
        if os.path.exists(target):
            os.remove(target)
            log_action(f"Deleted file {filename} from repo {repo_id}", caller, token.get("serviceId"), "DELETE")
            return jsonify({"ok": True})
        return jsonify({"error":"not found"}), 404

@app.route("/repo/<int:repo_id>/dir", methods=["POST"])
def repo_dir(repo_id):
    token = decode_token_from_header()
    caller = token.get("serviceName") if token else "anonymous"
    if not has_permission(caller, "/repo/dir", "POST"):
        return jsonify({"error":"forbidden"}), 403
    repo = repos_coll.find_one({"repoId": repo_id})
    if not repo:
        return jsonify({"error":"repo not found"}), 404
    dirname = request.json.get("dirname")
    if not dirname:
        return jsonify({"error":"dirname required"}), 400
    path = os.path.join(repo["path"], secure_filename(dirname))
    ensure_dir(path)
    log_action(f"Created dir {dirname} in repo {repo_id}", caller, token.get("serviceId"), "POST")
    return jsonify({"ok": True, "path": path})

@app.route("/logs", methods=["GET"])
def get_logs():
    token = decode_token_from_header()
    caller = token.get("serviceName") if token else "anonymous"
    if not has_permission(caller, "/repo", "GET"):
        return jsonify({"error":"forbidden"}), 403
    entries = list(logs_coll.find({}, {"_id":0}).sort("timestamp", -1).limit(100))
    return jsonify({"logs": entries})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
