.PHONY: up lab down logs test clean help

COMPOSE := podman compose

help:
	@echo "make up     Construye y levanta Vigía  → http://127.0.0.1:3000"
	@echo "make lab    Igual, más el objetivo de práctica 'lab'"
	@echo "make down   Detiene todo (conserva el historial)"
	@echo "make logs   Sigue los logs"
	@echo "make test   Corre los tests del backend (necesita Go)"
	@echo "make clean  Detiene todo y BORRA el historial (volumen de Postgres)"

# Crea .env con una contraseña de base de datos aleatoria si no existe.
.env:
	@cp .env.example .env
	@sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)/" .env
	@echo ".env creado con una contraseña aleatoria."

up: .env
	$(COMPOSE) up -d --build
	@echo "\nListo → http://127.0.0.1:$$(grep -E '^WEB_PORT=' .env | cut -d= -f2 | grep . || echo 3000)"

lab: .env
	$(COMPOSE) --profile lab up -d --build
	@echo "\nListo → http://127.0.0.1:$$(grep -E '^WEB_PORT=' .env | cut -d= -f2 | grep . || echo 3000)   (objetivo de práctica: lab)"

down:
	$(COMPOSE) --profile lab down

logs:
	$(COMPOSE) --profile lab logs -f --tail=50

test:
	cd backend && go vet ./... && go test ./...

clean:
	$(COMPOSE) --profile lab down -v
