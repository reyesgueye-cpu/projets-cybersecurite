from datetime import datetime, timedelta

debut = datetime(2026, 12, 26, 10, 0, 0)
# (IP address, user, result, number, seconds between two tests)
scenarios = [
    ("192.0.2.10", "alice", "Failed", 2, 20),
    ("192.0.2.10", "alice", "Accepted", 1, 5),
    ("203.0.113.5", "root", "Failed", 8, 3),
    ("203.0.113.5", "root", "Accepted", 1, 30),
    ("198.51.100.7", "admin", "Failed", 6, 600),
]

lines = []
for ip, user, result, number, ecart in scenarios:
    for i in range(number):
        t = debut + timedelta(seconds=i * ecart + (30 if result == "Accepted" else 0))
        lines.append(f"{t.isoformat()} {result} password for {user} from {ip}")

with open("auth.log", "w") as f:
    f.write("\n".join(sorted(lines)) + "\n")
print(len(lines), "lines written in auth.log")
