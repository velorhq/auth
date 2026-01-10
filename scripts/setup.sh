#!/bin/bash

set -e

echo "[*] Setting Authentication Service..."
echo ""

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "[-] Go is not installed. Please install Go 1.25 or higher"
    exit 1
fi

echo "[+] Go is installed: $(go version)"

# Install Go dependencies
echo "[*] Installing dependencies..."
go mod download
go mod tidy
echo "[+] Dependencies installed!"
echo ""

# # Generate secrets if .env doesn't exist
# if [ ! -f .env ]; then
#     echo "[*] Generating secrets..."
#     ./scripts/generate_secrets.sh > .env.generated
#     echo ""
#     echo "[+] Secrets generated in .env.generated"
#     echo "[!] Please copy these to .env file:"
#     cat .env.generated
#     echo ""
# else
#     echo "[+] .env file already exists, skipping..."
# fi

# Install migrate if not present
if ! command -v migrate &> /dev/null; then
    echo "[*] Installing migrate tool..."
    go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
    echo "[+] Migrate tool installed"
else
    echo "[+] Migrate tool already installed"
fi

# Run migrations
echo "[*] Running database migrations..."
migrate -verbose -path $(pwd)/migrations -database "postgresql://postgres:password@localhost:5432/auth_db?sslmode=disable" up
echo "[+] Migrations completed"
echo ""

echo "[+] Setup completed successfully"
