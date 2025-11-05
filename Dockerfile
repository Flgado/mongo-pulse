# Use Ubuntu as base image for better eBPF support
FROM ubuntu:24.04

# Set environment variables
ENV DEBIAN_FRONTEND=noninteractive
ENV GO_VERSION=1.25.3
ENV GOPATH=/go
ENV GOCACHE=/go/cache
ENV PATH=$PATH:/usr/local/go/bin

# Install system dependencies for eBPF and Go development
RUN apt-get update && apt-get install -y \
    wget \
    curl \
    git \
    build-essential \
    clang \
    llvm \
    libelf-dev \
    libbpf-dev \
    pkg-config \
    linux-headers-generic \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Go 1.25.3 to match your go.mod version
RUN wget https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz \
    && rm go${GO_VERSION}.linux-amd64.tar.gz

# Install bpftrace
ENV BPFTRACE_VERSION=v0.23.5
RUN wget https://github.com/bpftrace/bpftrace/releases/download/${BPFTRACE_VERSION}/bpftrace \
    && chmod +x bpftrace \
    && mv bpftrace /usr/local/bin/bpftrace

# Verify Go installation
RUN go version

# Create app directory
WORKDIR /app

# Copy Go module files first for better Docker layer caching
COPY go.mod go.sum* ./

# Download Go dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the Go application
RUN go build -o mongo-pulse .

# Make the binary executable and add capabilities for eBPF
RUN chmod +x mongo-pulse

# Set the entrypoint
ENTRYPOINT ["./mongo-pulse"]
