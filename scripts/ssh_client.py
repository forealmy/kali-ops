# -*- coding: utf-8 -*-
"""
Kali SSH 连接器 - 通过 paramiko 远程操作 Kali
"""
import os
import sys
from pathlib import Path

# 连接配置
KALI_HOST = "192.168.73.129"
KALI_PORT = 22
KALI_USER = "kali"
# SSH 私钥路径（跨平台兼容）
# Windows: C:\Users\<user>\.ssh\id_rsa
# Linux/Mac: ~/.ssh/id_rsa
SSH_KEY_PATH = str(Path.home() / ".ssh" / "id_rsa")

# 默认超时（秒）
DEFAULT_TIMEOUT = 30


def get_client():
    """获取 SSH 客户端（不连接）"""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return client


def connect(host=KALI_HOST, port=KALI_PORT, user=KALI_USER,
            key_path=SSH_KEY_PATH, timeout=DEFAULT_TIMEOUT):
    """连接到 Kali SSH"""
    client = get_client()
    try:
        client.connect(
            hostname=host,
            port=port,
            username=user,
            key_filename=key_path,
            timeout=timeout,
            look_for_keys=True,
            allow_agent=False,
        )
        # 启用TCP保活，防止空闲断开
        transport = client.get_transport()
        if transport:
            transport.set_keepalive(30)
        print(f"[SSH] Connected to {user}@{host}:{port}")
        return client
    except FileNotFoundError:
        print(f"[SSH] Key not found: {key_path}")
        raise
    except Exception as e:
        print(f"[SSH] Connection failed: {e}")
        raise


def run(client, command, timeout=60, get_pty=False):
    """
    在 Kali 上执行命令

    Args:
        client: paramiko.SSHClient 实例
        command: 命令字符串
        timeout: 超时秒数
        get_pty: 是否获取 PTY（交互式命令用）

    Returns:
        (stdout, stderr, exit_code)
    """
    try:
        stdin, stdout, stderr = client.exec_command(
            command,
            timeout=timeout,
            get_pty=get_pty,
        )
        # 分段读取，防止hang
        import socket
        out = b""
        err_bytes = b""
        try:
            # 读取stdout，最多等待timeout
            while True:
                chunk = stdout.read(4096)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        try:
            while True:
                chunk = stderr.read(4096)
                if not chunk:
                    break
                err_bytes += chunk
        except socket.timeout:
            pass
        out = out.decode("utf-8", errors="replace")
        err = err_bytes.decode("utf-8", errors="replace")
        # 获取退出码（设置较短超时）
        try:
            stdout.channel.settimeout(5)
            code = stdout.channel.recv_exit_status()
        except socket.timeout:
            code = -1
        return out, err, code
    except Exception as e:
        return "", str(e), -1


def run_bg(client, command, timeout=60):
    """
    后台执行命令（不等待返回）
    返回 channel 用于后续获取结果
    """
    transport = client.get_transport()
    channel = transport.open_session()
    channel.exec_command(command)
    return channel


class KaliConnector:
    """Kali SSH 连接管理器"""

    def __init__(self, host=KALI_HOST, port=KALI_PORT,
                 user=KALI_USER, key_path=SSH_KEY_PATH):
        self.host = host
        self.port = port
        self.user = user
        self.key_path = key_path
        self.client = None

    def connect(self):
        """建立连接"""
        self.client = connect(
            self.host, self.port, self.user, self.key_path
        )
        return self

    def run(self, command, timeout=60, get_pty=False):
        """执行命令并返回结果"""
        if not self.client:
            raise RuntimeError("Not connected. Call connect() first.")
        return run(self.client, command, timeout, get_pty)

    def upload(self, local_path, remote_path):
        """上传文件到 Kali"""
        if not self.client:
            raise RuntimeError("Not connected.")
        sftp = self.client.open_sftp()
        sftp.put(local_path, remote_path)
        sftp.close()
        print(f"[SFTP] Uploaded: {local_path} -> {remote_path}")

    def download(self, remote_path, local_path):
        """从 Kali 下载文件"""
        if not self.client:
            raise RuntimeError("Not connected.")
        sftp = self.client.open_sftp()
        sftp.get(remote_path, local_path)
        sftp.close()
        print(f"[SFTP] Downloaded: {remote_path} -> {local_path}")

    def disconnect(self):
        """断开连接"""
        if self.client:
            self.client.close()
            self.client = None
            print(f"[SSH] Disconnected from {self.host}")

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.disconnect()

    def is_connected(self):
        """检查连接是否存活"""
        if not self.client:
            return False
        transport = self.client.get_transport()
        return transport is not None and transport.is_active()


# ==================== 快捷命令 ====================

def nmap_scan(target, extra_args="-sV -sC -p-"):
    """快捷 nmap 扫描"""
    with KaliConnector() as k:
        cmd = f"nmap {extra_args} {target}"
        out, err, code = k.run(cmd)
        return out, err, code


def sqlmap_check(url):
    """快捷 sqlmap 检测"""
    with KaliConnector() as k:
        cmd = f"sqlmap -u '{url}' --batch --dbs"
        out, err, code = k.run(cmd, timeout=300)
        return out, err, code


def dirb_scan(url):
    """快捷 dirb 目录扫描"""
    with KaliConnector() as k:
        cmd = f"dirb {url}"
        out, err, code = k.run(cmd, timeout=300)
        return out, err, code
