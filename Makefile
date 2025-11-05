.PHONY: generate build docker-build docker-run clean

# Generate eBPF bytecode
generate:
	go generate

# Build the Go application locally
build: generate
	go build -o mongo-pulse .

# Build Docker image
docker-build:
	docker build -t mongo-pulse .

# Run Docker container with required privileges and mounts
docker-run: docker-build
	docker run --rm --privileged \
		-v /sys/kernel/tracing:/sys/kernel/tracing \
		-v /usr/lib:/usr/lib \
		mongo-pulse

# Run locally with sudo (requires eBPF privileges)
run: generate
	sudo go run .

# Clean built artifacts
clean:
	rm -f mongo-pulse
	docker rmi mongo-pulse 2>/dev/null || true

# Default target
all: build