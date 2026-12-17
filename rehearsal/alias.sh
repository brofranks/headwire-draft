ip -6 addr del 2001:db8:43::20/64 dev hbr
within 2 ip -6 addr add 2001:db8:43::20/64 dev eth0 nodad
within 2 ip6tables -I INPUT -p udp -d 2001:db8:43::20 --dport 51822 -j DROP
for sample in baseline candidate multiple preferred; do
    echo "CASE $sample"
    mode=single
    bin=$new
    case $sample in
        baseline) bin=$old;;
        multiple) mode=v6;;
        preferred)
            mode=v6
            within 2 ip -6 route replace 2001:db8:43::1/128 dev eth0 src 2001:db8:43::2
        ;;
    esac
    within 2 ip -6 route get 2001:db8:43::1
    within 2 ip6tables -Z INPUT
    launch 2 "$bin" "$mode"
    p2=$pid
    launch 1 "$bin" "$mode"
    p1=$pid
    ip netns exec hw2 tcpdump -ni eth0 -q -l -t 'ip6 and udp and (port 51821 or port 51822)' >"$dir/trace" 2>"$dir/info" &
    cap=$!
    timeout 10 bash -c 'until grep -q "listening on" "$1"; do sleep .1; done' _ "$dir/info"
    status ping 100.81.55.2 |tee "$dir/ping"
    started=$SECONDS
    outcome=delivered
    timeout 20 bash -c 'until ip netns exec hw1 ping -q -c1 -W1 100.81.55.2 >/dev/null; do :; done' || { test "$?" = 124; outcome=timeout; }
    echo "RESULT $sample $outcome after $((SECONDS-started)) seconds"
    within 2 ip6tables -nvxL INPUT |grep DROP
    kill -INT "$cap"
    wait "$cap"
    sort "$dir/trace" |uniq -c |head -35
    if [[ $outcome == timeout ]]; then
        grep -c 'Failed to send handshake response: no UDP or DERP addr' "$dir/log2"
    else
        payload
    fi
    stop
done
