import os
import struct
import kuzu

DB_PATH = "./usb_callgraph_db"
PIPE_PATH = "/tmp/qemu_trace_pipe"

db = kuzu.Database(DB_PATH)
conn = kuzu.Connection(db)

try:
    conn.execute("CREATE NODE TABLE Function (id INT64, PRIMARY KEY(id))")
    conn.execute("CREATE REL TABLE CALLS (FROM Function TO Function)")
except:
    pass

if os.path.exists(PIPE_PATH): os.remove(PIPE_PATH)
os.mkfifo(PIPE_PATH)
os.chmod(PIPE_PATH, 0o666)

print(f"[*] Turbo Ingestor Active. Waiting for QEMU...")

try:
    while True:
        fd = os.open(PIPE_PATH, os.O_RDONLY)
        with os.fdopen(fd, "rb", buffering=0) as pipe:
            # Buffer edges in memory for this run
            edges_to_add = set() 
            
            while True:
                data = pipe.read(16)
                if not data or len(data) < 16: break
                
                src, dst = struct.unpack("qq", data)
                edges_to_add.add((src, dst))

            if edges_to_add:
                # Use a single Batch for the whole run
                print(f"[*] Processing {len(edges_to_add)} unique edges...")
                for s, d in edges_to_add:
                    conn.execute(f"MERGE (a:Function {{id: {s}}})")
                    conn.execute(f"MERGE (b:Function {{id: {d}}})")
                    conn.execute(f"MATCH (a:Function), (b:Function) WHERE a.id = {s} AND b.id = {d} MERGE (a)-[:CALLS]->(b)")
                
                count = conn.execute("MATCH (a:Function) RETURN COUNT(*)").get_next()[0]
                print(f"[+] Committed Batch. Unique Functions in DB: {count}")
            else:
                print("[!] QEMU disconnected, but 0 instructions were traced.")

except KeyboardInterrupt:
    print("\nStopping...")
finally:
    if os.path.exists(PIPE_PATH): os.remove(PIPE_PATH)
