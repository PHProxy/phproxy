FROM php:8.6.0-apache@sha256:17e914da4f48db2a395f3a9e69206cd311b2d8dfdebc802477a31a69a246ecff

LABEL org.opencontainers.image.title="PHProxy" \
      org.opencontainers.image.description="A self-contained PHP web proxy" \
      org.opencontainers.image.source="https://github.com/PHProxy/phproxy" \
      org.opencontainers.image.licenses="GPL-3.0-only"

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libonig-dev \
    && docker-php-ext-install -j"$(nproc)" mbstring \
    && apt-mark manual libonig5 \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y --auto-remove \
        libonig-dev libc6-dev libc-dev-bin linux-libc-dev $PHPIZE_DEPS \
    && rm -rf /var/lib/apt/lists/* \
    && cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
    && printf '%s\n' \
        'expose_php=Off' \
        'display_errors=Off' \
        'log_errors=On' \
        'error_reporting=E_ALL' \
        'memory_limit=128M' \
        'max_execution_time=30' \
        'max_input_time=30' \
        'default_socket_timeout=15' \
        'post_max_size=8M' \
        'upload_max_filesize=8M' \
        'session.use_strict_mode=1' \
        'session.use_only_cookies=1' \
        'session.cookie_httponly=1' \
        'session.cookie_samesite=Lax' \
        'session.save_path=/tmp' \
        > "$PHP_INI_DIR/conf.d/phproxy.ini" \
    && chown root:root /var/www/html \
    && chmod 0555 /var/www/html

COPY --chown=0:0 --chmod=0444 index.php /var/www/html/index.php
COPY --chown=0:0 --chmod=0444 LICENSE.md /usr/share/licenses/phproxy/LICENSE.md

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl --fail --silent --max-time 3 --output /dev/null 'http://127.0.0.1/' || exit 1

EXPOSE 80
