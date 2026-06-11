from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime

# ==========================
# Packet Counters
# ==========================
total_packets = 0
tcp_count = 0
udp_count = 0
icmp_count = 0


def packet_callback(packet):
    global total_packets, tcp_count, udp_count, icmp_count

    if packet.haslayer(IP):

        total_packets += 1

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        # Protocol Detection
        if packet.haslayer(TCP):
            protocol = "TCP"
            tcp_count += 1

        elif packet.haslayer(UDP):
            protocol = "UDP"
            udp_count += 1

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            icmp_count += 1

        else:
            protocol = "Other"

        # Display Packet Information
        print("\n" + "=" * 60)
        print(f"PACKET #{total_packets}")
        print("=" * 60)
        print(f"Source IP      : {source_ip}")
        print(f"Destination IP : {destination_ip}")
        print(f"Protocol       : {protocol}")
        print(f"Packet Size    : {packet_size} bytes")

        # Payload Analysis
        print("\nPayload Preview:")

        try:
            payload = bytes(packet.payload)

            if payload:

                printable_chars = sum(
                    1 for b in payload[:50]
                    if 32 <= b <= 126
                )

                if printable_chars > 20:
                    try:
                        print(
                            payload[:50].decode(
                                errors="ignore"
                            )
                        )
                    except:
                        print("[Partially Readable Data]")
                else:
                    print("[Encrypted / Binary Data]")

            else:
                print("[No Payload]")

        except:
            print("[Payload Unavailable]")

        print("=" * 60)

        # Save packet information
        with open(
            "packet_logs.txt",
            "a",
            encoding="utf-8"
        ) as log:

            log.write(
                f"{datetime.now()} | "
                f"Source: {source_ip} | "
                f"Destination: {destination_ip} | "
                f"Protocol: {protocol} | "
                f"Size: {packet_size} bytes\n"
            )


print("=" * 60)
print("ADVANCED NETWORK TRAFFIC ANALYZER")
print("=" * 60)
print("Capturing live packets...")
print("Logging packets to packet_logs.txt")
print("Press CTRL + C to stop")
print("=" * 60)

try:
    sniff(
        prn=packet_callback,
        store=False
    )

except KeyboardInterrupt:
    pass

finally:

    print("\n")
    print("=" * 60)
    print("TRAFFIC SUMMARY REPORT")
    print("=" * 60)
    print(f"Total Packets Captured : {total_packets}")
    print(f"TCP Packets            : {tcp_count}")
    print(f"UDP Packets            : {udp_count}")
    print(f"ICMP Packets           : {icmp_count}")
    print("=" * 60)

    print("\nLog file saved as packet_logs.txt")
    print("Program terminated successfully.")