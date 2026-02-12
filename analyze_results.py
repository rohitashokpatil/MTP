import kuzu

db = kuzu.Database("./usb_callgraph_db")
conn = kuzu.Connection(db)

print("--- TOP 10 EXECUTED KERNEL FUNCTIONS (BY ADDRESS) ---")
# This query counts how many times a function was the target of a call
query = """
    MATCH (a:Function)-[r:CALLS]->(b:Function)
    RETURN b.id, COUNT(r) AS execution_count
    ORDER BY execution_count DESC
    LIMIT 10
"""

results = conn.execute(query)
while results.has_next():
    row = results.get_next()
    # Convert back to hex for easier debugging in the Linux System.map
    addr = hex(row[0] & 0xFFFFFFFFFFFFFFFF)
    print(f"Address: {addr} | Hits: {row[1]}")
