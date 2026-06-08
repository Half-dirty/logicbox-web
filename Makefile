APP=logicbox-web

run:
	go run ./cmd/web

build:
	go build -o bin/$(APP) ./cmd/web

fmt:
	gofmt -w cmd internal

docker-up:
	docker compose up --build

docker-down:
	docker compose down

clean:
	rm -rf bin
