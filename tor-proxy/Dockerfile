FROM alpine:3.20
RUN apk add --no-cache tor && adduser -D -u 1002 toruser && mkdir -p /var/lib/tor && chown toruser /var/lib/tor
COPY torrc.template /etc/tor/torrc.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
USER toruser
ENTRYPOINT ["/entrypoint.sh"]
