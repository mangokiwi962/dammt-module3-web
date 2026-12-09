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

## 2. Chạy nhanh trên máy cá nhân / Laptop / Server

### Cách A: Chạy trực tiếp bằng Go (khi code/debug nhanh)
Mở PowerShell tại `m3_web/m3_web_backend`:

```powershell
$env:JWT_SECRET = "dev-only-secret-key-change-before-deployment-123456"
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
Invoke-RestMethod http://localhost:8301/health
```

---

## 3. Tài khoản demo mặc định (khi `SEED_DEMO_DATA=true`)

| Username | Password | Role | `user_id` | Ghi chú |
|---|---|---|---|---|
| `admin` | `123456` | `admin` | `user_002` | Toàn quyền CRUD Site, Script, User, Credential, Rules |
| `minh` | `123456` | `user` | `user_001` | Chỉ xem; bị `403` khi gọi API quản trị; được phép `site_google`, chặn `site_youtube` |

---

## 4. Danh sách API tích hợp theo sheet `Yêu cầu tích hợp`

Base URL nội bộ trong Docker network **`proxy_system`**: **`http://m3_web_backend:8301`**
*(Mặc định `REQUIRE_INTERNAL_API_KEY=false` để các module gọi thẳng trong mạng `proxy_system` không cần đăng nhập; nginx chặn `/api/internal/...` từ cổng web ngoài.)*

### A. Dành cho Module 1 (`m1_proxy`)
- **Lấy danh sách cấu hình Site (Row 7):** `GET /api/internal/sites` (alias `/contract-b/config`)
  - Trả về `{"version": "v...", "updated_at": "...", "sites": [...]}` với đầy đủ trường: `site_id`, `enabled`, `target_url`, `upstream`, `path_prefix`, `strip_path_prefix`, `hosts`, `ports`, `script_name`, `intercept`, `auth_required`, `asset_proxy_enabled`, `flaresolverr_enabled`, `contract_a_timeout_ms`, `max_intercept_body_bytes`, `credential_injection`, `cred_type`.
- **Lấy nội dung Script mới nhất (Row 8):** `GET /api/internal/sites/{site_id}/scripts/{script_name}`
  - Trả về `200`: `{"site_id", "script_name", "language", "version", "entry_point", "content", "content_base64", "status"}`; trả `404` nếu không tồn tại.
- **Xác thực & phân quyền người dùng (Row 9):** `GET /api/auth/verify?site_id={site_id}`
  - Nhận Cookie (`m3_token`, `access_token`, `token`) hoặc `Authorization: Bearer ...`.
  - Trả `200` `{"valid": true, "user_id", "username", "role", "roles": [...]}`; trả `401` kèm `login_url` nếu chưa đăng nhập; trả `403` nếu user không có quyền vào `site_id`.
- **Đẩy Traffic Event:** `POST /api/traffic-events` (lưu DB và stream qua `WS /ws/traffic`).

### B. Dành cho Module 2 (`m2_contract`)
- **Module 3 chủ động đăng ký Credential (Row 4):** khi Admin thêm/sửa Credential và đặt `MODULE2_CREDENTIAL_URL` (vd `http://m2_contract_api:8000/credentials/register`), Backend tự động gửi `POST` đúng JSON chuẩn của Module 2 (`user_id`, `site_id`, `cred_type`, `api_key`/`api_key_header` hoặc `username`/`password` hoặc `bearer_token` hoặc `session_cookie`).
- **Module 2 lấy lại Credential khi restart / thiếu RAM (Row 5):**
  - `GET /api/internal/credentials/{site_id}/{user_id}` → trả thông tin credential kèm mảng `credentials: [...]` đúng chuẩn Module 2 (`404` nếu không có).
  - `GET /api/internal/credentials?site_id=&user_id=` → trả danh sách `{ "credentials": [...] }` toàn bộ credential đang active (hỗ trợ đồng bộ lại sau restart).
- **Lấy Script (Contract B):** `GET /contract-b/scripts/{site_id}/{script_name}` (alias `/api/internal/sites/{site_id}/scripts/{script_name}`).

### C. Dành cho Module 4 (`m4_ids`)
- `GET /contract-b/sensitive-routes` (alias `/api/internal/sensitive-routes`) → trả `{ "version", "updated_at", "routes": [...] }`.

### D. Dành cho Module 5 (`m5_quota`)
- **Lấy cấu hình Rate Limit & Quota (Row 14):** `GET /api/internal/rules` (alias `/rules.json`, `/contract-b/traffic-rules`)
  - Trả về `rate_limits` (mảng `limits[]` hỗ trợ `period` / `time_window_seconds`) và `quota_limits` (`user_id`, `limit_bytes`, `bandwidth_limit_mb`, `reset_period`).

### E. Dành cho Web UI (Lâm)
- **Auth:** `POST /api/auth/login` (cấp `access_token` + set cookie `access_token` và `m3_token`), `POST /api/auth/logout`, `GET /api/auth/me`
- **Site + Version + Rollback:** `GET/POST /api/sites`, `GET/PUT/DELETE /api/sites/{site_id}`, `GET /api/sites/{site_id}/versions`, `POST /api/sites/{site_id}/rollback`
- **Script + Version + Rollback:** `GET/POST /api/sites/{site_id}/scripts`, `GET/PUT/DELETE /api/sites/{site_id}/scripts/{script_name}`, `GET /api/sites/{site_id}/scripts/{script_name}/versions`, `POST /api/sites/{site_id}/scripts/{script_name}/rollback`
- **Traffic, User, Credential, Rules:** `GET /api/traffic-events`, `WS /ws/traffic`, `/api/users`, `/api/roles/{role_name}/permissions`, `/api/credentials`, `/api/sensitive-routes`, `/api/traffic-rules`.
*(Mọi lỗi `4xx` đều trả về JSON chuẩn `{"error": "..."}`.)*
