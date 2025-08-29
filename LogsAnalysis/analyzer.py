import pandas as pd

# Load login logs from CSV
df = pd.read_csv("login_logs.csv")

# Show first few rows
print("==== Login Logs Preview ====")
print(df.head(), "\n")

# Detect suspicious behavior
suspicious_users = df[df['status'] == 'failed'].groupby('user').size()
suspicious_ips = df[df['status'] == 'failed'].groupby('ip').size()

print("==== Suspicious Users (multiple failed attempts) ====")
for user, count in suspicious_users.items():
    if count >= 3:  # threshold for brute force
        print(f"User {user} had {count} failed attempts ⚠️")

print("\n==== Suspicious IPs (multiple failed attempts) ====")
for ip, count in suspicious_ips.items():
    if count >= 3:
        print(f"IP {ip} had {count} failed attempts ⚠️")

# Detect false positives (failed attempts followed by success)
false_positives = []
for user in df['user'].unique():
    user_logs = df[df['user'] == user]['status'].tolist()
    if "failed" in user_logs and "success" in user_logs:
        false_positives.append(user)

print("\n==== Possible False Positives ====")
for user in false_positives:
    print(f"User {user} had failed attempts but later succeeded ✅")
