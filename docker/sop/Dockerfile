#
# This file is part of the PHP Privacy project.
#
# For the full copyright and license information, please view the LICENSE
# file that was distributed with this source code.
#
# The SOP command line interface of PHP Privacy (bin/php-privacy-sop), built from this
# tree. If the sodium extension of the base image lacks ML-KEM, it is rebuilt
# against libsodium 1.0.22; once the base image provides ML-KEM, that step is
# skipped. The FFI extension is built as well, so that bin/php-privacy-sop can use
# libargon2 for Argon2 S2K.
# Build it from a git checkout, so that Composer can tell the version.
#
#   docker build -f docker/sop/Dockerfile -t php-privacy-sop .
#   docker run --rm -i php-privacy-sop version --extended

FROM php:cli

ARG LIBSODIUM_URL=https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz
ARG LIBSODIUM_SHA256=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends $PHPIZE_DEPS argon2 git libargon2-1 libffi-dev libffi8 libgmp-dev libonig-dev unzip; \
    if ! php -r 'exit(function_exists("sodium_crypto_kem_mlkem768_keypair") ? 0 : 1);'; then \
        curl -fsSL -o /tmp/libsodium.tar.gz "$LIBSODIUM_URL"; \
        echo "$LIBSODIUM_SHA256  /tmp/libsodium.tar.gz" | sha256sum -c -; \
        mkdir /tmp/libsodium; \
        tar xzf /tmp/libsodium.tar.gz -C /tmp/libsodium --strip-components=1; \
        cd /tmp/libsodium; \
        ./configure --disable-static; \
        make -j"$(nproc)"; \
        make install; \
        ldconfig; \
        cd /; \
        docker-php-ext-install -j"$(nproc)" sodium; \
        rm -rf /tmp/libsodium /tmp/libsodium.tar.gz; \
    fi; \
    docker-php-ext-configure ffi --with-ffi; \
    docker-php-ext-install -j"$(nproc)" ffi gmp mbstring; \
    rm -rf /var/lib/apt/lists/*; \
    php -r 'exit(function_exists("sodium_crypto_kem_mlkem768_keypair") ? 0 : 1);'; \
    php -r 'exit(class_exists("FFI") ? 0 : 1);'

COPY --from=composer /usr/bin/composer /usr/bin/composer
COPY . /opt/php-privacy
RUN cd /opt/php-privacy && composer install --no-dev --no-interaction --no-progress --classmap-authoritative

ENTRYPOINT ["php", "-d", "memory_limit=1G", "/opt/php-privacy/bin/php-privacy-sop"]
