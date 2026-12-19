# syntax=docker/dockerfile:1

# Stage 1: build OpenSSL 4.1.1 CLI (with NIST post-quantum ML-DSA & SLH-DSA)
FROM php:8.3-cli AS openssl-builder

ARG OPENSSL_VERSION=4.1.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        perl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build
RUN curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" -o openssl.tar.gz \
    && tar -xzf openssl.tar.gz \
    && cd "openssl-${OPENSSL_VERSION}" \
    && ./Configure \
        --prefix=/usr/local/openssl4 \
        --openssldir=/usr/local/openssl4 \
        --libdir=lib \
        no-tests \
        no-docs \
    && make -j"$(nproc)" \
    && make install_sw \
    && rm -rf /tmp/build

# Stage 2: lightweight PHP 8.3 CLI runtime with OpenSSL 4.x + pcntl + pdo_sqlite
FROM php:8.3-cli

RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        unzip \
    && docker-php-ext-install pcntl \
    && echo "memory_limit=512M" > /usr/local/etc/php/conf.d/qbtc.ini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=openssl-builder /usr/local/openssl4 /usr/local/openssl4
RUN echo "/usr/local/openssl4/lib" > /etc/ld.so.conf.d/openssl4.conf \
    && ldconfig

ENV PATH="/usr/local/openssl4/bin:${PATH}"

# Verify OpenSSL 4 + ML-DSA-65 are live at build time
RUN openssl version \
    && openssl list -signature-algorithms | grep -qi "ML-DSA-65"

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

WORKDIR /app

COPY composer.json composer.lock ./
RUN composer install --no-interaction --prefer-dist --no-scripts

COPY . .
RUN composer dump-autoload --optimize --no-interaction

CMD ["php", "bin/regtest.php"]
