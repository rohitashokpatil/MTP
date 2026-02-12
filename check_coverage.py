import kuzu

# Path to your symbols
SYSTEM_MAP_PATH = "/home/rohit/fuzz_work/linux-6.6.1/System.map"

sys_map = {}
try:
    with open(SYSTEM_MAP_PATH, "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 3:
                sys_map[int(parts[0], 16)] = parts[2]
    print(f"[*] Successfully loaded {len(sys_map)} symbols.")
except FileNotFoundError:
    print(f"[!] Error: Could not find System.map at {SYSTEM_MAP_PATH}")

db = kuzu.Database("./usb_callgraph_db")
conn = kuzu.Connection(db)

print(f"\n{'Address':<18} | {'Hits':<8} | {'Function Name'}")
print("-" * 65)

# Get raw hits from the DB
query = """
    MATCH (a:Function)-[r:CALLS]->(b:Function)
    RETURN b.id, COUNT(r) AS hits
    ORDER BY hits DESC
"""

results = conn.execute(query)
printed_count = 0
while results.has_next() and printed_count < 20:
    row = results.get_next()
    addr_int = row[0]
    hits = row[1]
    
    # Handle signed/unsigned conversion for the hex display
    addr_hex = addr_int & 0xFFFFFFFFFFFFFFFF 
    name = sys_map.get(addr_hex, "Unknown/Internal")
    
    # FILTERING LOGIC: Skip the noise
    noise_keywords = ['spin_lock', 'spin_unlock', 'rcu', 'ktime', 'apic', 'tick', 'idle']
    if any(key in name.lower() for key in noise_keywords):
        continue

    print(f"{hex(addr_hex):<18} | {hits:<8} | {name}")
    printed_count += 1
