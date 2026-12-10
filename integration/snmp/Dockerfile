FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache net-snmp \
    && printf '%s\n' \
       "agentaddress udp:161" \
       "rocommunity public default" \
       "sysdescr threeblindmice-lab-snmp" \
       > /etc/snmp/snmpd.conf
EXPOSE 161/udp
CMD ["snmpd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmpd.conf"]
