from scapy.all import sniff, UDP, Raw, IP, conf
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
import numpy as np
import time, sys

LISTEN_PORT   = 5005
CAPTURE_SECS  = 30
OUTPUT_CSV    = "traffic_data.csv"
OUTPUT_PLOT   = "traffic_results.png"

records = []
t0 = time.time()

def classify_payload(raw_bytes: bytes) -> str:
    if raw_bytes[:6] == b"VIDEO|":
        return "video-like"
    elif raw_bytes[:5] == b"CTRL|":
        return "control-like"
    else:
        return "unknown"

def on_packet(pkt):
    if not (pkt.haslayer(UDP) and pkt.haslayer(Raw)):
        return
    if pkt[UDP].dport != LISTEN_PORT and pkt[UDP].sport != LISTEN_PORT:
        return
    payload = bytes(pkt[Raw])
    elapsed = time.time() - t0
    cls     = classify_payload(payload)
    src_ip  = pkt[IP].src if pkt.haslayer(IP) else "?"
    records.append({"timestamp":round(elapsed,4),"class":cls,
                    "size":len(payload),"src_ip":src_ip})
    print(f"  [{elapsed:6.2f}s] {cls:14} | {len(payload):4} bytes | src={src_ip}")

def build_report():
    if not records:
        print("No packets captured. Verify Arduino Serial Monitor is printing.")
        sys.exit(1)
    df = pd.DataFrame(records)
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"\nSaved → {OUTPUT_CSV}")
    print("\n" + "="*54)
    print("  TRAFFIC CLASSIFICATION REPORT")
    print("="*54)
    for cls in df["class"].unique():
        sub = df[df["class"]==cls].copy().sort_values("timestamp")
        intervals = sub["timestamp"].diff().dropna()*1000
        bw = sub["size"].sum()*8/CAPTURE_SECS
        print(f"\n  Class : {cls.upper()}")
        print(f"    Packets  : {len(sub)}")
        print(f"    Avg size : {sub['size'].mean():.1f} bytes")
        print(f"    Avg interval : {intervals.mean():.1f} ms")
        print(f"    Bandwidth : {bw:,.0f} bps ({bw/1000:.1f} kbps)")

    fig = plt.figure(figsize=(14,8))
    fig.suptitle("Traffic Classification — Arduino Flow Tags",fontsize=14,fontweight="bold")
    gs  = gridspec.GridSpec(2,2,figure=fig,hspace=0.4,wspace=0.35)
    cls_list = df["class"].unique()
    colors   = {"video-like":"#2196F3","control-like":"#E91E63","unknown":"#9E9E9E"}

    ax1 = fig.add_subplot(gs[0,0])
    for c in cls_list:
        ax1.hist(df[df["class"]==c]["size"],bins=20,alpha=0.7,
                 label=c,color=colors.get(c,"gray"))
    ax1.set_xlabel("Packet Size (bytes)"); ax1.set_ylabel("Count")
    ax1.set_title("Size Distribution"); ax1.legend(fontsize=9)

    ax2 = fig.add_subplot(gs[0,1])
    for c in cls_list:
        sub=df[df["class"]==c]
        ax2.scatter(sub["timestamp"],sub["size"],label=c,
                    color=colors.get(c,"gray"),alpha=0.4,s=8)
    ax2.set_xlabel("Time (s)"); ax2.set_ylabel("Size (bytes)")
    ax2.set_title("Traffic Timeline"); ax2.legend(fontsize=9)

    ax3 = fig.add_subplot(gs[1,0])
    counts=df["class"].value_counts()
    ax3.bar(counts.index,counts.values,
            color=[colors.get(c,"gray") for c in counts.index],edgecolor="white")
    ax3.set_ylabel("Packet Count"); ax3.set_title("Packets per Class")
    ax3.tick_params(axis="x",labelsize=9)

    ax4 = fig.add_subplot(gs[1,1])
    bins=np.arange(0,CAPTURE_SECS+1,1.0)
    for c in cls_list:
        sub=df[df["class"]==c]; bw=[]
        for i in range(len(bins)-1):
            m=(sub["timestamp"]>=bins[i])&(sub["timestamp"]<bins[i+1])
            bw.append(sub[m]["size"].sum()*8)
        ax4.plot(bins[:-1],bw,label=c,color=colors.get(c,"gray"),linewidth=1.2,alpha=0.85)
    ax4.set_xlabel("Time (s)"); ax4.set_ylabel("Bandwidth (bps)")
    ax4.set_title("Bandwidth Over Time"); ax4.legend(fontsize=9)

    plt.savefig(OUTPUT_PLOT,dpi=150,bbox_inches="tight")
    plt.show()
    print(f"Plot saved → {OUTPUT_PLOT}")

if __name__ == "__main__":
    iface = conf.ifaces.dev_from_index(15)
    print(f"Listening on UDP port {LISTEN_PORT} for {CAPTURE_SECS}s ...")
    print(f"Using interface: {iface}")
    sniff(filter=f"udp port {LISTEN_PORT}", prn=on_packet,
          timeout=CAPTURE_SECS, store=False, iface=iface)
    build_report()