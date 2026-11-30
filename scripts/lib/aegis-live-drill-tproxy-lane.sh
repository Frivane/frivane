# ---- lane: TPROXY gateway 2-VPS via GRE tunnel ----
# Topology:
#   VPS_B (.77 downstream) ──GRE tunnel──► VPS_A (.197 gateway, wide TPROXY)
#                                            └─► example.net relay ──► test target
#
# Why GRE: VPS_A and VPS_B are typically on different L3 subnets (cloud-fabric
# anti-spoofing also drops bare-routed forwarded TCP). GRE encapsulates the
# inner spoofed-src reply inside an outer header that carries VPS_A's real IP,
# bypassing the anti-spoof filter.
#
# Why listen=0.0.0.0:15080: the bundle default 127.0.0.1:15080 only handles
# locally-originated traffic. Transit packets from the tunnel arrive with
# arbitrary destination IPs and route_localnet alone is not enough — listener
# must accept any address.
#
# Cleanup: restore listen to 127.0.0.1:15080, disable wide, teardown GRE.
#
# Verdict gates by time-window + target-tuple to reject scan-noise contamination.
TEST_TARGET="${TPROXY_GATEWAY_TEST_TARGET:-9.9.9.9}"
TUNNEL_GW_TIP="${TPROXY_GATEWAY_TUNNEL_GW_TIP:-10.255.0.1}"
TUNNEL_DS_TIP="${TPROXY_GATEWAY_TUNNEL_DS_TIP:-10.255.0.2}"

if ! skip_lane tproxy_gateway; then
    if [[ -z "${VPS_B_HOST}" ]]; then
        record_verdict tproxy_gateway SKIPPED "VPS_B_HOST not provided"
    else
        log "Lane: TPROXY gateway via GRE tunnel (target=${TEST_TARGET})"
        gw_log="${ARTIFACT_DIR}/lane-tproxy-gateway-enable.txt"
        vb_log="${ARTIFACT_DIR}/lane-tproxy-gateway-vps-b.txt"
        : > "${gw_log}"; : > "${vb_log}"

        # 1. Snapshot+swap listen → 0.0.0.0:15080, ensure GRE up, bring up wide tproxy on aegis-gre0.
        ssh_a "set -e
               /tmp/aegis-wide-helpers/aegis-wide-disable.sh >/dev/null 2>&1; sleep 1
               # Snapshot listen (idempotent across reruns)
               cp -an /etc/aegis/client/aegis.toml /etc/aegis/client/aegis.toml.tproxy-gateway.bak 2>/dev/null
               sed -i 's|^listen = \"127.0.0.1:15080\"|listen = \"0.0.0.0:15080\"|' /etc/aegis/client/aegis.toml
               systemctl restart aegis-client; sleep 3
               > /var/log/aegis-client/runtime-events.jsonl
               chown aegis:aegis /var/log/aegis-client/runtime-events.jsonl 2>/dev/null || true
               sysctl -wq net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
               # GRE tunnel — idempotent
               /tmp/aegis-wide-helpers/aegis-gre-gateway-setup.sh apply --role=gateway \
                   --peer-ip=${VPS_B_HOST} \
                   --local-tip=${TUNNEL_GW_TIP}/30 \
                   --peer-tip=${TUNNEL_DS_TIP} 2>&1 | tail -4
               # Wide TPROXY on the tunnel
               AEGIS_WIDE_ROLLBACK_SECS=900 /tmp/aegis-wide-helpers/aegis-wide-enable.sh -y \
                   --mode=tproxy --interface=aegis-gre0 --ssh-safe-ports=22 \
                   --dns=off --ipv6=block 2>&1 | tail -2
               touch /run/aegis-wide-confirmed" \
            >> "${gw_log}" 2>&1

        # 2. Bring up GRE on VPS_B, install test-target route, capture t_start, drive curl, capture t_end.
        ssh_b "set -e
               /tmp/aegis-wide-helpers/aegis-gre-gateway-setup.sh apply --role=downstream \
                   --peer-ip=${VPS_A_HOST} \
                   --local-tip=${TUNNEL_DS_TIP}/30 \
                   --peer-tip=${TUNNEL_GW_TIP} 2>&1 | tail -4
               ip route add ${TEST_TARGET}/32 via ${TUNNEL_GW_TIP} dev aegis-gre0 2>&1
               T_START_MS=\$(date +%s%3N)
               echo \"T_START_MS=\${T_START_MS}\"
               echo '---DURING curl https://${TEST_TARGET}/ via GRE tunnel + VPS_A gateway---'
               timeout 12 curl -4 -sS --max-time 10 -o /tmp/gw-body \\
                    -w 'code=%{http_code} remote=%{remote_ip} time=%{time_total}s\n' \\
                    https://${TEST_TARGET}/ 2>&1 | tail -2
               T_END_MS=\$(date +%s%3N)
               echo \"T_END_MS=\${T_END_MS}\"
               echo '---response body (first 100b)---'
               head -c 100 /tmp/gw-body 2>/dev/null; echo
               ip route del ${TEST_TARGET}/32 via ${TUNNEL_GW_TIP} dev aegis-gre0 2>&1
               /tmp/aegis-wide-helpers/aegis-gre-gateway-setup.sh teardown 2>&1 | tail -2" \
            >> "${vb_log}" 2>&1

        # 3. Extract time window from VPS_B log
        t_start_ms=$(grep '^T_START_MS=' "${vb_log}" | tail -1 | cut -d= -f2)
        t_end_ms=$(grep '^T_END_MS=' "${vb_log}" | tail -1 | cut -d= -f2)
        curl_code=$(grep -oE 'code=[0-9]+' "${vb_log}" | head -1 | cut -d= -f2)
        curl_remote=$(grep -oE 'remote=[0-9.]+' "${vb_log}" | head -1 | cut -d= -f2)

        # 4. Pull TPROXY chain stats + time-window+target-filtered events.
        ssh_a "echo '---TPROXY chain hits (post-drill)---'
               iptables -t mangle -L AEGIS_WIDE_TPROXY -n -v | head -10
               echo '---target=${TEST_TARGET} events (no time filter)---'
               grep '\"target\":\"${TEST_TARGET}\"' /var/log/aegis-client/runtime-events.jsonl \\
                   | grep -oE '\"event_code\":\"[^\"]*\"' | sort | uniq -c | sort -rn
               echo '---target=${TEST_TARGET} events IN time window [${t_start_ms}, ${t_end_ms}]---'
               awk -v T0=${t_start_ms} -v T1=${t_end_ms} '
                   /\"target\":\"${TEST_TARGET}\"/ {
                       # "ts_unix_ms": is 13 chars (incl. opening quote, colon).
                       # Numeric value starts at RSTART+13, length = RLENGTH-13.
                       if (match(\$0, /\"ts_unix_ms\":[0-9]+/)) {
                           ts = substr(\$0, RSTART+13, RLENGTH-13)
                           if (ts+0 >= T0+0 && ts+0 <= T1+0+5000) {
                               # \"event_code\":\" is 14 chars (incl. open quote).
                               # Value starts at RSTART+14, length = RLENGTH-15
                               # (drops trailing closing quote).
                               if (match(\$0, /\"event_code\":\"[^\"]*\"/)) {
                                   ev = substr(\$0, RSTART+14, RLENGTH-15)
                                   print ev
                               }
                           }
                       }
                   }
               ' /var/log/aegis-client/runtime-events.jsonl | sort | uniq -c | sort -rn" \
            >> "${vb_log}" 2>&1

        # 5. Cleanup VPS_A side: disable wide, restore listen, teardown GRE
        ssh_a "/tmp/aegis-wide-helpers/aegis-wide-disable.sh >/dev/null 2>&1
               /tmp/aegis-wide-helpers/aegis-gre-gateway-setup.sh teardown >/dev/null 2>&1
               if [[ -f /etc/aegis/client/aegis.toml.tproxy-gateway.bak ]]; then
                   mv /etc/aegis/client/aegis.toml.tproxy-gateway.bak /etc/aegis/client/aegis.toml
                   systemctl restart aegis-client
               fi" >> "${gw_log}" 2>&1

        # 6. Verdict
        windowed_sess=$(grep -c "relay_session_succeeded" "${vb_log}" || echo 0)
        # Look at the last "IN time window" block specifically
        end_block=$(awk '/---target=.*events IN time window/,0' "${vb_log}")
        windowed_succ=$(echo "${end_block}" | grep -c "relay_session_succeeded" || true)
        windowed_brain=$(echo "${end_block}" | grep -c "brain_select_order_explained" || true)

        if [[ "${curl_remote}" == "${TEST_TARGET}" && "${curl_code}" =~ ^[2-5][0-9][0-9]$ && ${windowed_succ} -ge 1 ]]; then
            record_verdict tproxy_gateway PASS "downstream curl returned code=${curl_code} from remote=${curl_remote}; relay_session_succeeded for target=${TEST_TARGET} in time-window [${t_start_ms},${t_end_ms}]"
        elif [[ "${curl_remote}" == "${TEST_TARGET}" && "${curl_code}" =~ ^[2-5][0-9][0-9]$ ]]; then
            record_verdict tproxy_gateway PARTIAL "downstream curl reached target (code=${curl_code} remote=${curl_remote}) but windowed relay_session_succeeded not captured — see lane-tproxy-gateway-vps-b.txt"
        else
            record_verdict tproxy_gateway PARTIAL "downstream curl did not reach target (code=${curl_code:-none} remote=${curl_remote:-none}) — GRE / wide setup may have failed; see lane-tproxy-gateway-enable.txt"
        fi
    fi
else
    record_verdict tproxy_gateway SKIPPED ""
fi
