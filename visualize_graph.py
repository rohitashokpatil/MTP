import kuzu
from pyvis.network import Network

db = kuzu.Database("./usb_callgraph_db")
conn = kuzu.Connection(db)

# Initialize the interactive map
net = Network(height="750px", width="100%", bgcolor="#222222", font_color="white", directed=True)

# Fetch edges from the database
# We limit to 200 edges to keep the browser fast
query = """
    MATCH (a:Function)-[r:CALLS]->(b:Function)
    RETURN a.id, b.id
    LIMIT 200
"""

results = conn.execute(query)
while results.has_next():
    row = results.get_next()
    src = hex(row[0] & 0xFFFFFFFFFFFFFFFF)
    dst = hex(row[1] & 0xFFFFFFFFFFFFFFFF)
    
    # Add nodes and edges
    net.add_node(src, label=src, title=src)
    net.add_node(dst, label=dst, title=dst)
    net.add_edge(src, dst)

# Save and open
net.show("usb_fuzz_graph.html", notebook=False)
print("[*] Visualization saved to usb_fuzz_graph.html. Open it in your browser!")
