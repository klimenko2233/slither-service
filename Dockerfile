FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    git \
    build-essential \
    curl \
    wget \
    && rm -rf /var/lib/apt/lists/*

RUN wget https://github.com/ethereum/solidity/releases/download/v0.8.21/solc-static-linux \
    && chmod +x solc-static-linux \
    && mv solc-static-linux /usr/local/bin/solc

RUN git clone https://github.com/OpenZeppelin/openzeppelin-contracts.git /openzeppelin-contracts \
    && cd /openzeppelin-contracts \
    && git checkout v4.9.0

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Запускаем сервер
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]