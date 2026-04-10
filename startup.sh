#!/usr/bin/env bash
# =============================================================================
# Inkeep Agents — Production Startup Script
# =============================================================================
# Handles:
#   1. Prerequisite checks (docker, docker compose plugin, env file)
#   2. Secret generation (if --generate-secrets flag)
#   3. CA certificate generation for SpiceDB mTLS
#   4. docker compose pull + up
#   5. Migration runner (waits for DBs, then runs one-shot migrate)
#   6. Health verification
#   7. Backup reminder
#
# Usage:
#   ./startup.sh                         # normal startup
#   ./startup.sh --generate-secrets      # first run: generate all secrets
#   ./startup.sh --migrate-only          # re-run migrations only
#   ./startup.sh --down                  # stop everything
#   ./startup.sh --logs [service]        # tail logs
#   ./startup.sh --status                # show container status
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

COMPOSE_FILE="docker-compose.prod.yml"
ENV_FILE=".env.production"
ENV_TEMPLATE=".env.production.template"
CERTS_DIR="certs"

# ─── Colour output ──────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { echo -e "${BLUE}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}   $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*" >&2; }
error()   { echo -e "${RED}[ERR]${RESET}   $*" >&2; exit 1; }

# ─── Prerequisite checks ────────────────────────────────────────────────────
check_prereqs() {
    info "Checking prerequisites..."

    if ! command -v docker &>/dev/null; then
        error "Docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/"
    fi

    DOCKER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo "0")
    if [[ "$(printf '%s\n' "20.10.0" "$DOCKER_VERSION" | sort -V | head -n1)" != "20.10.0" ]]; then
        warn "Docker version $DOCKER_VERSION detected. 20.10.0+ recommended."
    fi

    if ! docker compose version &>/dev/null; then
        if command -v docker-compose &>/dev/null; then
            warn "docker-compose (v1) found. Prefer 'docker compose' (v2 plugin)."
            COMPOSE_CMD="docker-compose"
        else
            error "docker compose plugin not found. Install Docker Compose V2: https://docs.docker.com/compose/install/"
        fi
    else
        COMPOSE_CMD="docker compose"
    fi

    $COMPOSE_CMD --version | head -n1 || error "Could not determine docker compose version"

    if [[ ! -f "$ENV_FILE" ]]; then
        if [[ -f "$ENV_TEMPLATE" ]]; then
            cp "$ENV_TEMPLATE" "$ENV_FILE"
            chmod 600 "$ENV_FILE"
            warn ".env.production not found — created from template."
            warn "Edit $ENV_FILE and fill in all secrets before re-running."
            info "Required secrets: ANTHROPIC_API_KEY, OPENAI_API_KEY, CLOUDFLARE_TUNNEL_TOKEN,"
            info "                   INKEEP_AGENTS_MANAGE_UI_USERNAME/PASSWORD,"
            info "                   JWT signing secrets, and SPICEDB_PRESHARED_KEY."
            exit 0
        else
            error ".env.production not found. Copy .env.production.template and fill in secrets."
        fi
    fi

    # Source env to make variables available
    set -a
    source "$ENV_FILE"
    set +a

    success "Prerequisites OK"
}

# ─── Generate secrets ────────────────────────────────────────────────────────
generate_secrets() {
    info "Generating secrets (writes to $ENV_FILE)..."

    # Don't overwrite existing values (only generate empty ones)
    # shellcheck disable=SC2016
    update_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE" 2>/dev/null || true; }
    get_env() { grep "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"' || echo ""; }

    gen_rand() { openssl rand -base64 32 | tr -d '=\n/+'; }
    gen_hex()  { openssl rand -hex 32; }
    gen_rsa()  { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null; }
    gen_rsa_pub() { openssl pkey -in /tmp/_privkey.pem -pubout 2>/dev/null; }

    # DB credentials
    [[ -z "$(get_env DOLTGRES_USER)" ]]         && update_env DOLTGRES_USER         "inkeep_dolt"          || true
    [[ -z "$(get_env DOLTGRES_PASSWORD)" ]]      && update_env DOLTGRES_PASSWORD      "$(gen_rand)"           || true
    [[ -z "$(get_env DOLTGRES_DB)" ]]            && update_env DOLTGRES_DB            "inkeep_agents"        || true
    [[ -z "$(get_env POSTGRES_USER)" ]]          && update_env POSTGRES_USER          "inkeep_run"            || true
    [[ -z "$(get_env POSTGRES_PASSWORD)" ]]      && update_env POSTGRES_PASSWORD      "$(gen_rand)"           || true
    [[ -z "$(get_env POSTGRES_DB)" ]]            && update_env POSTGRES_DB            "inkeep_agents"        || true
    [[ -z "$(get_env SPICEDB_POSTGRES_USER)" ]]  && update_env SPICEDB_POSTGRES_USER  "inkeep_spicedb"       || true
    [[ -z "$(get_env SPICEDB_POSTGRES_PASSWORD)" ]] && update_env SPICEDB_POSTGRES_PASSWORD "$(gen_rand)" || true
    [[ -z "$(get_env SPICEDB_POSTGRES_DB)" ]]    && update_env SPICEDB_POSTGRES_DB    "spicedb"             || true

    # Auth secrets
    [[ -z "$(get_env INKEEP_AGENTS_JWT_SIGNING_SECRET)" ]] \
        && update_env INKEEP_AGENTS_JWT_SIGNING_SECRET "$(gen_rand)" || true
    [[ -z "$(get_env BETTER_AUTH_SECRET)" ]] \
        && update_env BETTER_AUTH_SECRET "$(gen_rand)" || true
    [[ -z "$(get_env SPICEDB_PRESHARED_KEY)" ]] \
        && update_env SPICEDB_PRESHARED_KEY "$(gen_rand)" || true
    [[ -z "$(get_env INKEEP_AGENTS_RUN_API_BYPASS_SECRET)" ]] \
        && update_env INKEEP_AGENTS_RUN_API_BYPASS_SECRET "$(gen_rand)" || true

    # RSA key pair for temp JWT (used in dev flows)
    if [[ -z "$(get_env INKEEP_AGENTS_TEMP_JWT_PRIVATE_KEY)" ]]; then
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/_privkey.pem 2>/dev/null
        PRIVKEY=$(cat /tmp/_privkey.pem | base64 | tr -d '\n')
        PUBKEY=$(openssl pkey -in /tmp/_privkey.pem -pubout 2>/dev/null | base64 | tr -d '\n')
        rm -f /tmp/_privkey.pem
        update_env INKEEP_AGENTS_TEMP_JWT_PRIVATE_KEY "$PRIVKEY"
        update_env INKEEP_AGENTS_TEMP_JWT_PUBLIC_KEY "$PUBKEY"
    fi

    # Optional Nango encryption key
    [[ -z "$(get_env NANGO_ENCRYPTION_KEY)" ]] \
        && update_env NANGO_ENCRYPTION_KEY "$(gen_hex)" || true

    # Default domain if not set
    [[ -z "$(get_env DOMAIN)" ]] && update_env DOMAIN "inkeep.yourdomain.com" || true

    success "Secrets generated (empty fields only)"
    info "Edit $ENV_FILE to verify and fill remaining values:"
    info "  - ANTHROPIC_API_KEY / OPENAI_API_KEY"
    info "  - CLOUDFLARE_TUNNEL_TOKEN"
    info "  - INKEEP_AGENTS_MANAGE_UI_USERNAME / INKEEP_AGENTS_MANAGE_UI_PASSWORD"
    info "  - DOMAIN"
    info "  - SMTP_* settings (if using email)"
}

# ─── Generate mTLS certificates for SpiceDB ────────────────────────────────
generate_spicedb_certs() {
    info "Generating SpiceDB mTLS certificates..."

    mkdir -p "$CERTS_DIR"

    # CA for internal PKI
    if [[ ! -f "$CERTS_DIR/internal-ca.key" ]]; then
        openssl genrsa -out "$CERTS_DIR/internal-ca.key" 4096 2>/dev/null
        openssl req -new -x509 -days 3650 -key "$CERTS_DIR/internal-ca.key" \
            -out "$CERTS_DIR/internal-ca.crt" \
            -subj "/CN=Inkeep-Internal-CA/O=Inkeep/C=NZ" 2>/dev/null
        chmod 600 "$CERTS_DIR/internal-ca.key"
        chmod 644 "$CERTS_DIR/internal-ca.crt"
        info "  Generated internal CA"
    fi

    # SpiceDB Postgres server cert (signed by internal CA)
    if [[ ! -f "$CERTS_DIR/postgres-server.key" ]]; then
        openssl genrsa -out "$CERTS_DIR/postgres-server.key" 2048 2>/dev/null
        chmod 600 "$CERTS_DIR/postgres-server.key"

        # SAN: matches Docker service name + hostname
        cat > /tmp/server_ext.cnf <<'EXTEOF'
[v3_req]
subjectAltName = DNS:inkeep-agents-spicedb-postgres-db,DNS:localhost,IP:127.0.0.1
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EXTEOF
        openssl req -new -key "$CERTS_DIR/postgres-server.key" \
            -out /tmp/postgres-server.csr \
            -subj "/CN=inkeep-spicedb-postgres/O=Inkeep/C=NZ" 2>/dev/null
        openssl x509 -req -days 730 -in /tmp/postgres-server.csr \
            -CA "$CERTS_DIR/internal-ca.crt" -CAkey "$CERTS_DIR/internal-ca.key" \
            -out "$CERTS_DIR/postgres-server.crt" \
            -extfile /tmp/server_ext.cnf -extensions v3_req 2>/dev/null
        chmod 644 "$CERTS_DIR/postgres-server.crt"

        rm -f /tmp/postgres-server.csr /tmp/server_ext.cnf
        info "  Generated SpiceDB Postgres mTLS cert"
    fi

    success "SpiceDB mTLS certificates ready"
}

# ─── Pull images ─────────────────────────────────────────────────────────────
pull_images() {
    info "Pulling latest images..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" pull --quiet
    success "Images pulled"
}

# ─── Start services ─────────────────────────────────────────────────────────
start_services() {
    info "Starting Inkeep Agents stack..."

    $COMPOSE_CMD -f "$COMPOSE_FILE" up -d

    success "Services started"
    $COMPOSE_CMD -f "$COMPOSE_FILE" ps
}

# ─── Wait for DBs to be healthy ────────────────────────────────────────────
wait_for_dbs() {
    info "Waiting for databases to become healthy..."

    local max_wait=180
    local elapsed=0
    local interval=5

    while true; do
        DOLTGRES_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps inkeep-agents-doltgres-db --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")
        POSTGRES_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps inkeep-agents-postgres-db --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")
        SPICEDB_PG_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps inkeep-agents-spicedb-postgres-db --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")

        printf "\r  Doltgres: %-10s  Postgres: %-10s  SpiceDB-Pg: %-10s  (waited %ds)" \
            "$DOLTGRES_STATUS" "$POSTGRES_STATUS" "$SPICEDB_PG_STATUS" "$elapsed"

        if [[ "$DOLTGRES_STATUS" == "healthy" && "$POSTGRES_STATUS" == "healthy" && "$SPICEDB_PG_STATUS" == "healthy" ]]; then
            printf "\n"
            success "All databases healthy"
            return 0
        fi

        if (( elapsed >= max_wait )); then
            printf "\n"
            error "Timeout waiting for databases. Check logs with: ./startup.sh --logs"
        fi

        sleep $interval
        (( elapsed += interval))
    done
}

# ─── Run migrations ──────────────────────────────────────────────────────────
run_migrations() {
    info "Running database migrations..."

    # Wait for DBs first
    wait_for_dbs

    # The migrate container is started but runs tail -f /dev/null by default.
    # Override its entrypoint to run migrations.
    $COMPOSE_CMD -f "$COMPOSE_FILE" run --rm \
        --entrypoint '["pnpm", "db:migrate"]' \
        inkeep-agents-migrate

    info "Running SpiceDB schema sync..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" run --rm \
        inkeep-agents-spicedb-migrate -- \
        /bin/ash -c 'while ! grpc_health_probe -addr=inkeep-agents-spicedb:50051 2>/dev/null; do sleep 1; done; /bin/spicedb migrate head --datastore-conn-uri="postgres://${SPICEDB_POSTGRES_USER}:${SPICEDB_POSTGRES_PASSWORD}@inkeep-agents-spicedb-postgres-db:5432/${SPICEDB_POSTGRES_DB}?sslmode=require"' \
        2>/dev/null || warn "SpiceDB migration may already be up to date"

    success "Migrations complete"
}

# ─── Health check ────────────────────────────────────────────────────────────
health_check() {
    info "Verifying service health..."

    local max_wait=60
    local elapsed=0

    while true; do
        NGINX_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps nginx --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")
        API_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps inkeep-agents-api --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")
        UI_STATUS=$($COMPOSE_CMD -f "$COMPOSE_FILE" ps inkeep-agents-manage-ui --format json 2>/dev/null \
            | grep -o '"Health":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "starting")

        printf "\r  nginx: %-10s  API: %-10s  UI: %-10s  (waited %ds)" \
            "$NGINX_STATUS" "$API_STATUS" "$UI_STATUS" "$elapsed"

        if [[ "$NGINX_STATUS" == "healthy" && "$API_STATUS" == "healthy" && "$UI_STATUS" == "healthy" ]]; then
            printf "\n"
            success "All services healthy"
            return 0
        fi

        if (( elapsed >= max_wait )); then
            printf "\n"
            warn "Some services not yet healthy after ${max_wait}s."
            warn "Run './startup.sh --logs' to diagnose."
            return 1
        fi

        sleep 3
        (( elapsed += 3))
    done
}

# ─── Print access info ───────────────────────────────────────────────────────
print_access_info() {
    local domain="${DOMAIN:-inkeep.yourdomain.com}"

    echo ""
    echo "══════════════════════════════════════════════════════════════"
    echo -e "  ${BOLD}Inkeep Agents — Production Stack is UP${RESET}"
    echo "══════════════════════════════════════════════════════════════"
    echo ""
    echo "  URL:         https://${domain}"
    echo "  API:         https://${domain}/api"
    echo "  UI health:   https://${domain}/health"
    echo "  SpiceDB:     https://spicedb.${domain}  (admin only)"
    echo ""
    echo "  ${YELLOW}IMPORTANT:${RESET}"
    echo "  - Ensure your Cloudflare Tunnel is active (cloudflared running)"
    echo "  - Set DNS for ${domain} to point to your Cloudflare Tunnel"
    echo "  - Enable Cloudflare proxy (orange cloud) for HTTPS"
    echo "  - Cloudflare Edge handles TLS; nginx listens on localhost only"
    echo ""
    echo "  ${BOLD}Useful commands:${RESET}"
    echo "  ./startup.sh --logs              # tail all logs"
    echo "  ./startup.sh --logs inkeep-api   # API logs only"
    echo "  ./startup.sh --status            # container status"
    echo "  ./startup.sh --migrate           # re-run migrations"
    echo "  docker volume ls | grep inkeep   # list data volumes"
    echo ""
    echo "  ${BOLD}Backups:${RESET}"
    echo "  Set up a cron job to snapshot Docker volumes:"
    echo "  docker run --rm -v inkeep-agents-prod_inkeep-agents-doltgres-data:/data ..."
    echo ""
}

# ─── Main ────────────────────────────────────────────────────────────────────
main() {
    echo ""
    echo -e "${BOLD}Inkeep Agents — Production Startup${RESET}"
    echo "================================"

    # Parse flags
    case "${1:-}" in
        --generate-secrets)
            check_prereqs
            generate_secrets
            exit 0
            ;;
        --migrate|--migrate-only)
            check_prereqs
            run_migrations
            exit 0
            ;;
        --down|--stop)
            info "Stopping services..."
            $COMPOSE_CMD -f "$COMPOSE_FILE" down
            success "Stopped"
            exit 0
            ;;
        --logs)
            shift
            if [[ -n "${1:-}" ]]; then
                $COMPOSE_CMD -f "$COMPOSE_FILE" logs -f --tail=100 "$1"
            else
                $COMPOSE_CMD -f "$COMPOSE_FILE" logs -f --tail=50
            fi
            exit 0
            ;;
        --status)
            $COMPOSE_CMD -f "$COMPOSE_FILE" ps
            exit 0
            ;;
        --pull)
            check_prereqs
            pull_images
            exit 0
            ;;
        --help|-h)
            echo "Usage: $0 [flag]"
            echo ""
            echo "  (no flag)           Full startup: checks → certs → pull → up → migrate → health"
            echo "  --generate-secrets  Generate all secrets into .env.production (idempotent)"
            echo "  --migrate           Run database migrations only"
            echo "  --down              Stop all services"
            echo "  --logs [service]     Tail logs (all or specific service)"
            echo "  --status            Show container status"
            echo "  --pull              Pull latest images without starting"
            echo "  --help              Show this help"
            exit 0
            ;;
        "")
            # Full startup
            ;;
        *)
            error "Unknown flag: $1. Use --help."
            ;;
    esac

    check_prereqs
    generate_spicedb_certs
    pull_images
    start_services
    run_migrations
    health_check
    print_access_info
}

main "$@"
