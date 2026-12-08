# Module 3: Central Config Server, Web UI & Auth (`m3_web`)

Thư mục triển khai chuẩn của **Nhóm 3** theo quy định `PROXY_SYSTEM/m3_web/`.

- **Backend (Uông Quốc Sơn):** `m3_web_backend` — Go (Gin) + SQLite (`modernc.org/sqlite`), chạy ở cổng **`8301`**.
- **Web UI (Trần Quý Lâm):** gắn vào service `m3_web_ui` (cổng host gợi ý **`8300`**, nằm trong dải `8300–8399`).
- **Auth / Security (Dương Quang Minh):** dùng chung `JWT_SECRET` (HS256) và schema Claims (`username`, `role`, `sub = user_id`), nên token cấp từ `auth-api` của Minh và token từ `m3_web_backend` tương thích lẫn nhau.

---

## 1. Cấu trúc thư mục

```text
m3_web/
├── docker-compose.yml       # Đã cấu hình prefix m3_, network proxy_system, healthcheck, resource limits
├── .env.example             # Mẫu biến môi trường (không chứa secret thật)
├── .env                     # Biến môi trường local (không commit lên Git)
├── README.md
└── m3_web_backend/
    ├── Dockerfile           # Multi-stage build, pin version cụ thể, non-root user (UID/GID 1000)
    ├── go.mod / go.sum
    ├── config/app.yaml      # Mount :ro vào /app/config:ro
    ├── data/                # Lưu SQLite DB (m3.db) & file script upload
    ├── logs/                # Lưu log backend.log
    ├── cmd/server/main.go
    └── internal/
```

---

## 2. Chạy nhanh trên máy cá nhân (Local)

### Cách A: Chạy trực tiếp bằng Go (khi code/debug nhanh)
Mở PowerShell tại `m3_web/m3_web_backend`:

```powershell
$env:JWT_SECRET = "dev-only-secret-key-change-before-deployment-123456"
$env:INTERNAL_API_KEY = "m3-internal-dev-key-2026"
$env:DB_PATH = "./data/m3.db"
$env:SCRIPTS_DIR = "./data/scripts"
$env:LOG_FILE = "./logs/backend.log"
go run ./cmd/server
```

Chạy toàn bộ unit/integration test:

```powershell
go test -v ./...
```

### Cách B: Chạy bằng Docker Compose (chuẩn môi trường tích hợp)
Mở PowerShell tại `m3_web`:

```powershell
# 1. Tạo file .env từ mẫu (chỉ làm lần đầu khi clone về máy mới / laptop / server)
Copy-Item .env.example .env

# 2. Tạo network chung proxy_system một lần ở máy cá nhân (trên server của thầy đã có sẵn)
docker network create proxy_system

# 3. Build và chạy container
docker compose up -d --build

# 4. Kiểm tra trạng thái healthy
docker compose ps
```

Kiểm tra nhanh API health:
```powershell
curl http://localhost:8301/health
```

---

## 3. Tài khoản demo mặc định (khi `SEED_DEMO_DATA=true`)

| Username | Password | Role | Ghi chú |
|---|---|---|---|
| `admin` | `123456` | `admin` | Toàn quyền CRUD Site, Script, User, Credential, Rules |
| `minh` | `123456` | `user` | Chỉ xem; bị `403` khi gọi API quản trị; được phép `site_google`, chặn `site_youtube` |

---

## 4. Danh sách API chính để gửi các nhóm & thành viên

### A. Dành cho Web UI (Lâm)
- **Auth:**
  - `POST /api/auth/login` (`{"username","password"}`) → trả `access_token` + set cookie `access_token`
  - `POST /api/auth/logout`
  - `GET /api/auth/me`
- **Site + Version + Rollback:**
  - `GET /api/sites`, `POST /api/sites`, `GET /api/sites/{site_id}`, `PUT /api/sites/{site_id}`, `DELETE /api/sites/{site_id}`
  - `GET /api/sites/{site_id}/versions`
  - `POST /api/sites/{site_id}/rollback` (`{"version": 1}`)
- **Script + Version + Rollback:**
  - `GET /api/sites/{site_id}/scripts`
  - `POST /api/sites/{site_id}/scripts` (hỗ trợ cả `multipart/form-data` field `file` lẫn JSON `{"script_name","content"}`)
  - `GET /api/sites/{site_id}/scripts/{script_name}`
  - `PUT /api/sites/{site_id}/scripts/{script_name}` (tạo version mới)
  - `GET /api/sites/{site_id}/scripts/{script_name}/versions`
  - `POST /api/sites/{site_id}/scripts/{script_name}/rollback` (`{"version": 1}` → tạo version mới mang nội dung bản cũ)
  - `DELETE /api/sites/{site_id}/scripts/{script_name}`
- **Live Traffic, User, Credential, Rules:**
  - `GET /api/traffic-events?site_id=&limit=`, `GET /api/traffic-events/{event_id}`, `WS /ws/traffic`
  - `GET/POST /api/users`, `PUT/DELETE /api/users/{user_id}`, `PUT /api/roles/{role_name}/permissions`
  - `GET/POST/PUT /api/credentials`, `DELETE /api/credentials/{credential_id}`
  - `GET/POST /api/sensitive-routes`, `DELETE /api/sensitive-routes/{route_id}`
  - `GET/PUT /api/traffic-rules`

*(Mọi lỗi `4xx` đều trả về JSON chuẩn `{"error": "..."}`.)*

### B. Dành cho các Module khác (nội bộ trên network `proxy_system`)
Base URL nội bộ trong Docker network `proxy_system`: **`http://m3_web_backend:8301`**
Header xác thực: `X-API-Key: <INTERNAL_API_KEY>`

Các endpoint được gắn song song ở cả `/contract-b/...` và `/api/internal/...` (để tương thích rule chặn `/api/internal/...` từ cổng web ngoài của nginx):
- **Module 1:**
  - `GET /contract-b/config` (hoặc `/api/internal/config`) — danh sách Site đang `active`, rule định tuyến, `script_name` đang `active`.
  - `POST /api/traffic-events` (hoặc `/api/internal/traffic-events`) — đẩy log `TRAFFIC_EVENT` để lưu DB và stream qua `WS /ws/traffic`.
- **Module 2:**
  - `GET /contract-b/scripts/{site_id}/{script_name}` (hoặc `/api/internal/scripts/...`) — trả `site_id, script_name, language, version, entry_point, content_base64, status`.
  - `GET /api/internal/credentials/{site_id}/{user_id}` & `POST/PUT /api/internal/credentials` (upsert theo `(site_id, user_id)`).
- **Module 3 (Minh Auth API compatibility):**
  - `POST /api/v1/auth/login`, `GET /api/v1/auth/verify`, `GET /api/v1/auth/check-access?site_id=...`
- **Module 4:**
  - `GET /contract-b/sensitive-routes` — trả `{ version, updated_at, routes[] }`.
- **Module 5:**
  - `GET /contract-b/traffic-rules` — trả `{ rate_limits[], quotas[] }`.
