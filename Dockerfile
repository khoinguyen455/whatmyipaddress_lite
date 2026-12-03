FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
EXPOSE 80
RUN apt-get update && \
    apt-get install --no-install-recommends -y \
    apache2 \
    php \
    sudo \
    libapache2-mod-php && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN sudo mkdir -p /var/www/html/cache && \
    sudo chown www-data:www-data /var/www/html/cache && \
    sudo chmod 755 /var/www/html/cache

RUN rm -rf /var/www/html/index.html
COPY index.php /var/www/html

ENTRYPOINT ["apachectl", "-D", "FOREGROUND"]
