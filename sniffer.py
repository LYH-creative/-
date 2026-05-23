import socket
import struct
import sys
import time

# 协议号常量（IP头中"协议"字段的取值）
PROTO_TCP  = 6
PROTO_UDP  = 17
PROTO_ICMP = 1

PROTO_NAME = {
    PROTO_TCP:  "TCP",
    PROTO_UDP:  "UDP",
    PROTO_ICMP: "ICMP",
}

def parse_ip_header(packet):
    """解析IPv4头部，返回源IP、目的IP、协议号、总长度、首部长度"""
    if len(packet) < 20:
        return None

    # 按IP头格式拆解前20字节（不含选项字段）
    # B=1字节无符号, H=2字节无符号, 4s=4字节字符串, ! = 网络字节序
    ip_header = struct.unpack("!BBHHHBBH4s4s", packet[:20])

    # 第0字节：高4位=版本号, 低4位=首部长度（单位4字节）
    version_ihl = ip_header[0]
    version = version_ihl >> 4         # 右移4位取高4位 → 版本号（IPv4=4）
    ihl = version_ihl & 0xF            # 按位与0x0F取低4位 → 首部长度
    header_len = ihl * 4               # 首部长度 ×4 = 实际字节数

    if version != 4:                   # 非IPv4，无法解析
        return None

    total_len  = ip_header[2]          # IP包总长度
    protocol   = ip_header[6]          # 上层协议号（6=TCP,17=UDP,1=ICMP）
    src_ip     = socket.inet_ntoa(ip_header[8])   # 4字节 → 点分十进制IP
    dst_ip     = socket.inet_ntoa(ip_header[9])

    return {
        "src_ip":     src_ip,
        "dst_ip":     dst_ip,
        "protocol":   protocol,
        "total_len":  total_len,
        "header_len": header_len,
    }


def parse_transport(packet, ip_info):
    """根据协议号解析传输层头部（TCP/UDP/ICMP），返回端口等信息"""
    protocol = ip_info["protocol"]
    header_len = ip_info["header_len"]

    # 跳过IP头，剩余部分即为传输层数据
    transport_data = packet[header_len:]

    # --- TCP解析：TCP头最少20字节 ---
    if protocol == PROTO_TCP and len(transport_data) >= 20:
        tcp = struct.unpack("!HHIIHHHH", transport_data[:20])
        return {
            "proto":    "TCP",
            "src_port": tcp[0],          # 源端口
            "dst_port": tcp[1],          # 目的端口
            "seq":      tcp[2],          # 序号
            "ack":      tcp[3],          # 确认号
            "flags":    tcp[5] & 0x3F,   # 取低6位=标志位(SYN/ACK/FIN/RST等)
        }

    # --- UDP解析：UDP头固定8字节 ---
    elif protocol == PROTO_UDP and len(transport_data) >= 8:
        udp = struct.unpack("!HHHH", transport_data[:8])
        return {
            "proto":    "UDP",
            "src_port": udp[0],
            "dst_port": udp[1],
            "length":   udp[2],
        }

    # --- ICMP解析：ICMP头前4字节（类型+代码+校验和） ---
    elif protocol == PROTO_ICMP and len(transport_data) >= 4:
        icmp = struct.unpack("!BBH", transport_data[:4])
        return {
            "proto": "ICMP",
            "type":  icmp[0],            # 8=请求, 0=应答
            "code":  icmp[1],
        }

    # 其他协议，仅显示协议号
    else:
        return {"proto": f"Other({protocol})", "src_port": 0, "dst_port": 0}


def format_packet(index, ip, trans, packet_len):
    """将解析结果格式化输出为一行"""
    proto_name = trans.get("proto", "?")

    # 拼接传输层信息（根据协议类型显示不同内容）
    if proto_name == "TCP":
        transport_str = f"TCP  {trans['src_port']:>5} -> {trans['dst_port']:<5}"
        flags_str = f" [flags=0x{trans['flags']:02X}]"   # 十六进制显示标志位
    elif proto_name == "UDP":
        transport_str = f"UDP  {trans['src_port']:>5} -> {trans['dst_port']:<5}"
        flags_str = ""
    elif proto_name == "ICMP":
        transport_str = f"ICMP type={trans['type']} code={trans['code']}"
        flags_str = ""
    else:
        transport_str = f"{proto_name:<8}"
        flags_str = ""

    # 拼接IP信息和数据包长度
    ip_str = f"{ip['src_ip']:<16} -> {ip['dst_ip']:<16}"
    len_str = f"{packet_len:>5}B"

    print(f"  [{index:>4}] {ip_str} | {transport_str} | {len_str}{flags_str}")


def match_filter(ip_info, trans, filter_proto):
    """判断数据包是否匹配用户选择的过滤协议"""
    if filter_proto is None:
        return True

    filter_upper = filter_proto.upper()
    proto_name = trans.get("proto", "").upper()

    if filter_upper in ("IP", "ALL", ""):        # 全部分析
        return True
    if filter_upper == "TCP" and "TCP" in proto_name:
        return True
    if filter_upper == "UDP" and "UDP" in proto_name:
        return True
    if filter_upper == "ICMP" and "ICMP" in proto_name:
        return True

    return False


def get_interfaces():
    """通过scapy获取本机所有网卡列表，返回[(名称, IP, 描述), ...]"""
    try:
        from scapy.all import get_if_list, IFACES
        interfaces = []
        for iface_name in get_if_list():
            try:
                iface = IFACES.dev_from_name(iface_name)
                ip = iface.ip if hasattr(iface, 'ip') and iface.ip else "N/A"
                interfaces.append((iface_name, ip, iface.description))
            except:
                interfaces.append((iface_name, "N/A", ""))
        return interfaces
    except ImportError:
        return []


def main():
    print("=" * 70)
    print("  网络嗅探器（scapy + Npcap 驱动版）")
    print("  协议栈分层分析：IP → TCP/UDP/ICMP")
    print("=" * 70)

    # 获取本机信息
    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except:
        local_ip = "0.0.0.0"
    print(f"\n本机 IP: {local_ip}")
    print(f"本机名:  {hostname}")

    # 检查scapy依赖
    try:
        from scapy.all import sniff
        from scapy.layers.inet import IP
    except ImportError:
        print("\n[!] 未安装 scapy，请运行: pip install scapy")
        print("[!] 同时请确保已安装 Npcap 驱动: https://npcap.com/#download")
        sys.exit(1)

    # 显示网卡列表，用户选择或自动选择
    interfaces = get_interfaces()
    print("\n可用网卡：")
    if interfaces:
        for i, (name, ip, desc) in enumerate(interfaces):
            desc_str = f" ({desc})" if desc else ""
            print(f"  [{i}] {name}  IP={ip}{desc_str}")

        print("\n" + "-" * 40)
        try:
            choice = input("选择网卡编号（直接回车=自动选择）: ").strip()
            if choice != "":
                iface_idx = int(choice)
                iface = interfaces[iface_idx][0]
            else:
                iface = None
        except (ValueError, IndexError):
            print("[!] 无效选择，使用自动选择")
            iface = None
    else:
        print("  (无法获取网卡列表，将使用默认网卡)")
        iface = None

    # 协议过滤选择
    print("\n" + "-" * 40)
    print("协议过滤选项：IP / TCP / UDP / ICMP / ALL（默认ALL=全部分析）")
    filter_proto = input("输入要分析的协议（直接回车=全部分析）: ").strip()
    if not filter_proto:
        filter_proto = "ALL"

    # 构造BPF底层过滤器（在内核层提前过滤，提升性能）
    bpf_filter = ""
    if filter_proto.upper() == "TCP":
        bpf_filter = "tcp"
    elif filter_proto.upper() == "UDP":
        bpf_filter = "udp"
    elif filter_proto.upper() == "ICMP":
        bpf_filter = "icmp"

    # 捕获数量
    try:
        count_str = input("捕获数据包数量（直接回车=不限，Ctrl+C 停止）: ").strip()
        max_count = int(count_str) if count_str else 0
    except ValueError:
        max_count = 0

    print(f"\n[+] 过滤器: {filter_proto.upper()}")
    print(f"[+] 网卡: {iface if iface else '自动'}")
    print(f"[+] 开始嗅探...（按 Ctrl+C 停止）\n")
    print("-" * 70)

    # 协议统计计数器
    stats = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}

    def packet_handler(pkt):
        """
        scapy回调函数：每抓到一个数据包就调用一次
        返回True → 停止抓包；返回其他值 → 继续
        """
        # 达到设定数量，停止抓包
        if max_count > 0 and stats["total"] >= max_count:
            return True

        # 跳过非IP数据包（如纯ARP包）
        if IP not in pkt:
            return

        # 取出IP层的原始二进制字节
        raw_bytes = bytes(pkt[IP])
        packet_len = len(raw_bytes)

        stats["total"] += 1

        # 解析IP头 → 获取源/目的IP、协议号等
        ip_info = parse_ip_header(raw_bytes)
        if ip_info is None:
            return

        # 解析传输层头 → 获取端口、标志位等
        trans_info = parse_transport(raw_bytes, ip_info)

        # 协议过滤
        if not match_filter(ip_info, trans_info, filter_proto):
            return

        # 按协议类型分类统计
        proto_name = trans_info.get("proto", "Other")
        if "TCP" in proto_name:
            stats["TCP"] += 1
        elif "UDP" in proto_name:
            stats["UDP"] += 1
        elif "ICMP" in proto_name:
            stats["ICMP"] += 1
        else:
            stats["Other"] += 1

        # 格式化打印
        format_packet(stats["total"], ip_info, trans_info, packet_len)

    # 启动嗅探（scapy + Npcap 驱动抓包）
    try:
        sniff(
            prn=packet_handler,     # 回调函数
            store=False,            # 不在内存中存储所有包（节省内存）
            iface=iface,            # 网卡名，None=自动选择
            filter=bpf_filter if bpf_filter else None,  # BPF底层过滤
        )
    except KeyboardInterrupt:
        print("\n\n[*] 用户中断")
    except PermissionError:
        print("\n[!] 权限不足！")
        print("[!] 请以管理员身份运行终端，并确保已安装 Npcap:")
        print("    https://npcap.com/#download")
        print("[!] 安装时请勾选「Install Npcap in WinPcap API-compatible Mode」")
    except OSError as e:
        print(f"\n[!] 系统错误: {e}")
        print("[!] 可能原因：")
        print("    1. Npcap 未安装 → 请访问 https://npcap.com/#download")
        print("    2. 网卡选择错误 → 请重新运行并选择正确的网卡")
        print("    3. 被安全软件拦截 → 请检查防火墙/杀毒软件设置")
    except Exception as e:
        print(f"\n[!] 错误: {e}")
        print("[!] 请确认 Npcap 已正确安装: https://npcap.com/#download")

    # 输出最终统计
    print("\n" + "=" * 70)
    print("  嗅探统计")
    print("=" * 70)
    print(f"  总数据包:  {stats['total']}")
    print(f"  TCP 包:    {stats['TCP']}")
    print(f"  UDP 包:    {stats['UDP']}")
    print(f"  ICMP 包:   {stats['ICMP']}")
    print(f"  其他协议:  {stats['Other']}")
    print("=" * 70)


if __name__ == "__main__":
    main()
