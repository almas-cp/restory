#!/usr/bin/env python3
"""
Kali Linux System Configuration Sync Tool
==========================================
Interactive CLI for syncing system configurations across devices.

Just run: python kali-sync.py

Author: kali-sync
Version: 2.0.0
"""

import base64
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

# ============================================================================
# Auto-install dependencies
# ============================================================================

def install_dependencies():
    """Install required packages if not present."""
    required = ["requests", "rich", "cryptography"]
    missing = []
    
    for package in required:
        try:
            __import__(package)
        except ImportError:
            missing.append(package)
    
    if missing:
        print(f"📦 Installing: {', '.join(missing)}")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q"] + missing)
        print("✓ Dependencies installed!\n")

install_dependencies()

import requests
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.table import Table
from rich.tree import Tree
from rich.text import Text
from rich.align import Align
from rich.style import Style
from rich.rule import Rule
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ============================================================================
# Configuration Constants
# ============================================================================

JSONBIN_API_URL = "https://api.jsonbin.io/v3/b"
APP_NAME = "kali-sync"
VERSION = "2.0.0"
CONFIG_DIR = Path.home() / ".config" / APP_NAME
BACKUP_DIR = CONFIG_DIR / "backups"
SYNCIGNORE_FILE = Path.home() / ".syncignore"
SESSION_FILE = CONFIG_DIR / "session.json"

# Encryption constants
CRYPTO_SALT = b"kali-sync-v1-salt-2024"
CRYPTO_ITERATIONS = 480000

# ============================================================================
# ENCRYPTED API KEY - For owner access (decrypt with password)
# ============================================================================
ENCRYPTED_API_KEY = "Z0FBQUFBQnBiZy1leEx5Qy04ZV9lMTRIb3NnRTNwLUlfMmpqWG1HOEpTWUdOUjl2NWFDMGoySFpNdjVDbS1XR3UzOHJwSFN3R0x5TnJqWXJMX3VfZHNzUmxONFRHeFBlVmttNmwxVFhHTHNNTENKc3kwZG1fLW9Yem9Db2tVaDF2WnRJdjlpMXM1NGQ="

# Default dotfiles to sync
DEFAULT_DOTFILES = [
    ".bashrc", ".zshrc", ".vimrc", ".profile", ".bash_aliases",
    ".bash_profile", ".gitconfig", ".tmux.conf", ".nanorc", ".screenrc",
]

# Default config directories to sync
DEFAULT_CONFIG_DIRS = [
    "nvim", "tmux", "htop", "neofetch", "fish", "terminator", "alacritty", "kitty",
]

# Sensitive files to NEVER sync
SENSITIVE_PATTERNS = [
    ".ssh/id_*", ".ssh/known_hosts", ".gnupg/", ".password-store/",
    "**/secrets*", "**/*password*", "**/*token*", "**/*credential*",
    ".env", ".netrc", ".npmrc", ".pypirc",
]

# ============================================================================
# Rich Console
# ============================================================================

console = Console()


# ============================================================================
# Encryption Functions
# ============================================================================

def derive_key(password: str) -> bytes:
    """Derive a Fernet-compatible key from a password."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CRYPTO_SALT,
        iterations=CRYPTO_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def decrypt_api_key(password: str) -> str:
    """Decrypt the stored API key using the provided password."""
    try:
        key = derive_key(password)
        fernet = Fernet(key)
        raw_encrypted = base64.urlsafe_b64decode(ENCRYPTED_API_KEY.encode())
        decrypted = fernet.decrypt(raw_encrypted)
        return decrypted.decode()
    except Exception:
        raise ValueError("Invalid password")


def encrypt_api_key(api_key: str, password: str) -> str:
    """Encrypt an API key."""
    key = derive_key(password)
    fernet = Fernet(key)
    encrypted = fernet.encrypt(api_key.encode())
    return base64.urlsafe_b64encode(encrypted).decode()


# ============================================================================
# Session Management
# ============================================================================

def save_session(api_key: str, is_owner: bool = False):
    """Save session to file (for current session only, not persisted long-term)."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    # We don't persist API keys for security, just remember for this session
    session = {
        "logged_in": True,
        "is_owner": is_owner,
        "timestamp": datetime.now().isoformat()
    }
    with open(SESSION_FILE, "w") as f:
        json.dump(session, f)


def clear_session():
    """Clear the session file."""
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class SyncProfile:
    """Represents a sync profile configuration."""
    name: str
    bin_id: Optional[str] = None
    created_at: Optional[str] = None
    last_sync: Optional[str] = None


@dataclass
class SyncData:
    """Represents the complete sync data structure."""
    profile: str
    timestamp: str
    hostname: str
    checksum: str
    packages: dict = field(default_factory=dict)
    dotfiles: dict = field(default_factory=dict)
    config_dirs: dict = field(default_factory=dict)
    aliases: list = field(default_factory=list)
    env_vars: dict = field(default_factory=dict)
    pip_packages: list = field(default_factory=list)
    git_config: dict = field(default_factory=dict)
    manual_tools: list = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "profile": self.profile,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "checksum": self.checksum,
            "packages": self.packages,
            "dotfiles": self.dotfiles,
            "config_dirs": self.config_dirs,
            "aliases": self.aliases,
            "env_vars": self.env_vars,
            "pip_packages": self.pip_packages,
            "git_config": self.git_config,
            "manual_tools": self.manual_tools,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "SyncData":
        return cls(
            profile=data.get("profile", "default"),
            timestamp=data.get("timestamp", ""),
            hostname=data.get("hostname", ""),
            checksum=data.get("checksum", ""),
            packages=data.get("packages", {}),
            dotfiles=data.get("dotfiles", {}),
            config_dirs=data.get("config_dirs", {}),
            aliases=data.get("aliases", []),
            env_vars=data.get("env_vars", {}),
            pip_packages=data.get("pip_packages", []),
            git_config=data.get("git_config", {}),
            manual_tools=data.get("manual_tools", []),
        )


# ============================================================================
# JSONBin.io API Client
# ============================================================================

class JSONBinClient:
    """Client for interacting with JSONBin.io API."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {
            "Content-Type": "application/json",
            "X-Master-Key": api_key
        }
    
    def create_bin(self, data: dict, name: str = "kali-sync-config") -> Optional[str]:
        """Create a new bin. Returns bin ID."""
        try:
            headers = {**self.headers, "X-Bin-Name": name}
            response = requests.post(JSONBIN_API_URL, json=data, headers=headers, timeout=60)
            response.raise_for_status()
            return response.json().get("metadata", {}).get("id")
        except requests.RequestException as e:
            console.print(f"[red]API Error:[/] {e}")
            return None
    
    def update_bin(self, bin_id: str, data: dict) -> bool:
        """Update an existing bin."""
        try:
            response = requests.put(f"{JSONBIN_API_URL}/{bin_id}", json=data, headers=self.headers, timeout=60)
            response.raise_for_status()
            return True
        except requests.RequestException as e:
            console.print(f"[red]API Error:[/] {e}")
            return False
    
    def get_bin(self, bin_id: str) -> Optional[dict]:
        """Get data from a bin."""
        try:
            response = requests.get(f"{JSONBIN_API_URL}/{bin_id}/latest", headers=self.headers, timeout=60)
            response.raise_for_status()
            return response.json().get("record")
        except requests.RequestException as e:
            console.print(f"[red]API Error:[/] {e}")
            return None


# ============================================================================
# Syncignore Handler
# ============================================================================

class SyncIgnore:
    """Handler for .syncignore file patterns."""
    
    def __init__(self):
        self.patterns: list[str] = list(SENSITIVE_PATTERNS)
        self._load_syncignore()
    
    def _load_syncignore(self):
        if SYNCIGNORE_FILE.exists():
            with open(SYNCIGNORE_FILE, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.patterns.append(line)
    
    def should_ignore(self, path: Path) -> bool:
        import fnmatch
        path_str = str(path)
        for pattern in self.patterns:
            if fnmatch.fnmatch(path_str, pattern) or fnmatch.fnmatch(path.name, pattern):
                return True
        return False


# ============================================================================
# Profile Manager
# ============================================================================

class ProfileManager:
    """Manage sync profiles."""
    
    def __init__(self):
        self.profiles_file = CONFIG_DIR / "profiles.json"
        self.profiles: dict[str, SyncProfile] = {}
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        self._load_profiles()
    
    def _load_profiles(self):
        if self.profiles_file.exists():
            with open(self.profiles_file, "r") as f:
                data = json.load(f)
                for name, profile_data in data.items():
                    self.profiles[name] = SyncProfile(
                        name=name,
                        bin_id=profile_data.get("bin_id"),
                        created_at=profile_data.get("created_at"),
                        last_sync=profile_data.get("last_sync")
                    )
    
    def _save_profiles(self):
        data = {name: {"bin_id": p.bin_id, "created_at": p.created_at, "last_sync": p.last_sync}
                for name, p in self.profiles.items()}
        with open(self.profiles_file, "w") as f:
            json.dump(data, f, indent=2)
    
    def get_profile(self, name: str) -> Optional[SyncProfile]:
        return self.profiles.get(name)
    
    def create_profile(self, name: str, bin_id: str) -> SyncProfile:
        profile = SyncProfile(name=name, bin_id=bin_id, created_at=datetime.now().isoformat())
        self.profiles[name] = profile
        self._save_profiles()
        return profile
    
    def update_last_sync(self, name: str):
        if name in self.profiles:
            self.profiles[name].last_sync = datetime.now().isoformat()
            self._save_profiles()
    
    def list_profiles(self) -> list[SyncProfile]:
        return list(self.profiles.values())


# ============================================================================
# System Data Collectors
# ============================================================================

def get_hostname() -> str:
    try:
        return subprocess.check_output(["hostname"], text=True).strip()
    except subprocess.SubprocessError:
        return "unknown"


def get_installed_packages() -> dict:
    packages = {"apt": [], "dpkg_manual": []}
    try:
        result = subprocess.run(["apt-mark", "showmanual"], capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            packages["apt"] = [p for p in result.stdout.strip().split("\n") if p]
    except (subprocess.SubprocessError, FileNotFoundError):
        pass
    return packages


def get_pip_packages() -> list[str]:
    try:
        result = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            return [p for p in result.stdout.strip().split("\n") if p]
    except subprocess.SubprocessError:
        pass
    return []


def get_git_config() -> dict:
    config = {}
    try:
        result = subprocess.run(["git", "config", "--global", "--list"], capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                if "=" in line:
                    key, value = line.split("=", 1)
                    config[key] = value
    except (subprocess.SubprocessError, FileNotFoundError):
        pass
    return config


def get_aliases() -> list[str]:
    aliases = []
    for alias_file in [".bashrc", ".zshrc", ".bash_aliases"]:
        filepath = Path.home() / alias_file
        if filepath.exists():
            try:
                with open(filepath, "r") as f:
                    for line in f:
                        if line.strip().startswith("alias "):
                            aliases.append(line.strip())
            except IOError:
                pass
    return list(set(aliases))


def get_env_vars() -> dict:
    env_vars = {}
    for env_file in [".bashrc", ".zshrc", ".profile", ".bash_profile"]:
        filepath = Path.home() / env_file
        if filepath.exists():
            try:
                with open(filepath, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("export ") and "=" in line:
                            var_part = line[7:]
                            if "=" in var_part:
                                key, value = var_part.split("=", 1)
                                if not any(s in key.lower() for s in ["password", "secret", "token", "key", "credential"]):
                                    env_vars[key] = value
            except IOError:
                pass
    return env_vars


def compress_content(content: str) -> str:
    compressed = gzip.compress(content.encode("utf-8"))
    return base64.b64encode(compressed).decode("ascii")


def decompress_content(compressed: str) -> str:
    raw = base64.b64decode(compressed.encode("ascii"))
    return gzip.decompress(raw).decode("utf-8")


def calculate_checksum(data: dict) -> str:
    return hashlib.md5(json.dumps(data, sort_keys=True).encode()).hexdigest()


# ============================================================================
# Main Sync Manager
# ============================================================================

class KaliSync:
    """Main sync manager class."""
    
    def __init__(self, api_key: str, profile: str = "default"):
        self.profile_name = profile
        self.api_key = api_key
        self.client = JSONBinClient(api_key)
        self.profile_manager = ProfileManager()
        self.sync_ignore = SyncIgnore()
        
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    
    def collect_dotfiles(self) -> dict[str, str]:
        dotfiles = {}
        home = Path.home()
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TaskProgressColumn(), console=console) as progress:
            task = progress.add_task("Collecting dotfiles...", total=len(DEFAULT_DOTFILES))
            
            for dotfile in DEFAULT_DOTFILES:
                filepath = home / dotfile
                if filepath.exists() and filepath.is_file() and not self.sync_ignore.should_ignore(filepath):
                    try:
                        content = filepath.read_text()
                        dotfiles[dotfile] = {
                            "compressed": len(content) > 1024,
                            "content": compress_content(content) if len(content) > 1024 else content
                        }
                    except IOError:
                        pass
                progress.update(task, advance=1)
        return dotfiles
    
    def collect_config_dirs(self) -> dict[str, dict]:
        config_dirs = {}
        config_base = Path.home() / ".config"
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TaskProgressColumn(), console=console) as progress:
            task = progress.add_task("Collecting config dirs...", total=len(DEFAULT_CONFIG_DIRS))
            
            for config_dir in DEFAULT_CONFIG_DIRS:
                dir_path = config_base / config_dir
                if dir_path.exists() and dir_path.is_dir():
                    config_dirs[config_dir] = {}
                    try:
                        for file_path in dir_path.rglob("*"):
                            if file_path.is_file() and not self.sync_ignore.should_ignore(file_path):
                                rel_path = str(file_path.relative_to(dir_path))
                                try:
                                    content = file_path.read_text()
                                    config_dirs[config_dir][rel_path] = {
                                        "compressed": len(content) > 1024,
                                        "content": compress_content(content) if len(content) > 1024 else content
                                    }
                                except (IOError, UnicodeDecodeError):
                                    pass
                    except PermissionError:
                        pass
                progress.update(task, advance=1)
        return config_dirs
    
    def collect_all_data(self) -> SyncData:
        console.print(Panel("[bold cyan]📦 Collecting System Configuration[/]", expand=False))
        
        data = SyncData(
            profile=self.profile_name,
            timestamp=datetime.now().isoformat(),
            hostname=get_hostname(),
            checksum="",
            packages=get_installed_packages(),
            dotfiles=self.collect_dotfiles(),
            config_dirs=self.collect_config_dirs(),
            aliases=get_aliases(),
            env_vars=get_env_vars(),
            pip_packages=get_pip_packages(),
            git_config=get_git_config(),
        )
        data.checksum = calculate_checksum(data.to_dict())
        return data
    
    def save(self, dry_run: bool = False) -> bool:
        sync_data = self.collect_all_data()
        
        if dry_run:
            self._show_sync_summary(sync_data, "Would be saved")
            return True
        
        profile = self.profile_manager.get_profile(self.profile_name)
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            task = progress.add_task("Uploading to JSONBin...", total=None)
            
            if profile and profile.bin_id:
                success = self.client.update_bin(profile.bin_id, sync_data.to_dict())
            else:
                bin_id = self.client.create_bin(sync_data.to_dict(), f"kali-sync-{self.profile_name}")
                if bin_id:
                    self.profile_manager.create_profile(self.profile_name, bin_id)
                    success = True
                else:
                    success = False
            
            if success:
                self.profile_manager.update_last_sync(self.profile_name)
                progress.update(task, description="[green]Upload complete!")
        
        if success:
            self._show_sync_summary(sync_data, "Saved")
            console.print("\n[bold green]✓ Configuration saved successfully![/]")
        else:
            console.print("\n[bold red]✗ Failed to save configuration[/]")
        return success
    
    def restore(self, dry_run: bool = False) -> bool:
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[bold red]Error:[/] No saved config for profile '{self.profile_name}'")
            return False
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            task = progress.add_task("Downloading from JSONBin...", total=None)
            data = self.client.get_bin(profile.bin_id)
            progress.update(task, description="[green]Download complete!")
        
        if not data:
            console.print("[bold red]✗ Failed to download configuration[/]")
            return False
        
        sync_data = SyncData.from_dict(data)
        
        if dry_run:
            self._show_sync_summary(sync_data, "Would be restored")
            return True
        
        if not Confirm.ask("\n[yellow]Apply these changes?[/]"):
            console.print("[dim]Restore cancelled[/]")
            return False
        
        self._create_backup()
        self._apply_dotfiles(sync_data.dotfiles)
        self._apply_config_dirs(sync_data.config_dirs)
        self._apply_git_config(sync_data.git_config)
        
        console.print("\n[bold green]✓ Configuration restored successfully![/]")
        return True
    
    def _create_backup(self):
        backup_name = f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        backup_path = BACKUP_DIR / backup_name
        backup_path.mkdir(parents=True, exist_ok=True)
        
        home = Path.home()
        for dotfile in DEFAULT_DOTFILES:
            src = home / dotfile
            if src.exists():
                shutil.copy2(src, backup_path / dotfile)
        
        console.print(f"[dim]Backup created: {backup_path}[/]")
    
    def _apply_dotfiles(self, dotfiles: dict):
        home = Path.home()
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TaskProgressColumn(), console=console) as progress:
            task = progress.add_task("Applying dotfiles...", total=len(dotfiles))
            for name, data in dotfiles.items():
                try:
                    content = data.get("content", "")
                    if data.get("compressed"):
                        content = decompress_content(content)
                    (home / name).write_text(content)
                except IOError:
                    pass
                progress.update(task, advance=1)
    
    def _apply_config_dirs(self, config_dirs: dict):
        config_base = Path.home() / ".config"
        for dir_name, files in config_dirs.items():
            dir_path = config_base / dir_name
            dir_path.mkdir(parents=True, exist_ok=True)
            for rel_path, data in files.items():
                filepath = dir_path / rel_path
                filepath.parent.mkdir(parents=True, exist_ok=True)
                try:
                    content = data.get("content", "")
                    if data.get("compressed"):
                        content = decompress_content(content)
                    filepath.write_text(content)
                except IOError:
                    pass
    
    def _apply_git_config(self, git_config: dict):
        for key, value in git_config.items():
            try:
                subprocess.run(["git", "config", "--global", key, value], capture_output=True, timeout=30)
            except subprocess.SubprocessError:
                pass
    
    def _show_sync_summary(self, sync_data: SyncData, action: str):
        table = Table(title=f"[bold]{action} Configuration Summary[/]")
        table.add_column("Category", style="cyan")
        table.add_column("Count", justify="right", style="green")
        
        table.add_row("APT Packages", str(len(sync_data.packages.get("apt", []))))
        table.add_row("Dotfiles", str(len(sync_data.dotfiles)))
        table.add_row("Config Directories", str(len(sync_data.config_dirs)))
        table.add_row("Aliases", str(len(sync_data.aliases)))
        table.add_row("Environment Variables", str(len(sync_data.env_vars)))
        table.add_row("Pip Packages", str(len(sync_data.pip_packages)))
        table.add_row("Git Config Entries", str(len(sync_data.git_config)))
        
        console.print(table)
        console.print(f"\n[dim]Timestamp: {sync_data.timestamp}[/]")
        console.print(f"[dim]Hostname: {sync_data.hostname}[/]")
    
    def list_stored(self) -> bool:
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[yellow]No saved config for profile '{self.profile_name}'[/]")
            return False
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            task = progress.add_task("Fetching stored config...", total=None)
            data = self.client.get_bin(profile.bin_id)
            progress.update(task, description="[green]Fetch complete!")
        
        if not data:
            console.print("[bold red]✗ Failed to fetch configuration[/]")
            return False
        
        sync_data = SyncData.from_dict(data)
        
        tree = Tree("[bold cyan]📁 Stored Configuration[/]")
        
        pkg_branch = tree.add("📦 [bold]Packages[/]")
        apt_pkgs = sync_data.packages.get("apt", [])
        pkg_branch.add(f"APT: {len(apt_pkgs)} packages")
        
        dot_branch = tree.add("📄 [bold]Dotfiles[/]")
        for dotfile in sync_data.dotfiles.keys():
            dot_branch.add(f"• {dotfile}")
        
        conf_branch = tree.add("⚙️  [bold]Config Directories[/]")
        for config_dir, files in sync_data.config_dirs.items():
            conf_branch.add(f"• {config_dir}/ ({len(files)} files)")
        
        pip_branch = tree.add("🐍 [bold]Pip Packages[/]")
        pip_branch.add(f"{len(sync_data.pip_packages)} packages")
        
        console.print(tree)
        console.print(f"\n[dim]Last synced: {profile.last_sync or 'Never'}[/]")
        return True
    
    def show_diff(self) -> bool:
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[yellow]No saved config for profile '{self.profile_name}'[/]")
            return False
        
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            task = progress.add_task("Comparing configurations...", total=None)
            stored_data = self.client.get_bin(profile.bin_id)
            progress.update(task, description="[green]Comparison complete!")
        
        if not stored_data:
            return False
        
        stored = SyncData.from_dict(stored_data)
        current = self.collect_all_data()
        
        console.print(Panel("[bold cyan]📊 Configuration Differences[/]", expand=False))
        
        if stored.checksum == current.checksum:
            console.print("[green]✓ Configurations are identical[/]")
            return True
        
        console.print("[yellow]⚠ Configurations differ[/]")
        
        stored_pkgs = set(stored.packages.get("apt", []))
        current_pkgs = set(current.packages.get("apt", []))
        
        new_pkgs = current_pkgs - stored_pkgs
        removed_pkgs = stored_pkgs - current_pkgs
        
        if new_pkgs or removed_pkgs:
            console.print("\n[bold]Package Changes:[/]")
            for pkg in list(new_pkgs)[:10]:
                console.print(f"  [green]+ {pkg}[/]")
            for pkg in list(removed_pkgs)[:10]:
                console.print(f"  [red]- {pkg}[/]")
        
        return True
    
    def rollback(self) -> bool:
        backups = sorted(BACKUP_DIR.iterdir(), reverse=True) if BACKUP_DIR.exists() else []
        
        if not backups:
            console.print("[yellow]No backups found[/]")
            return False
        
        console.print("[bold cyan]Available Backups:[/]")
        for i, backup in enumerate(backups[:10], 1):
            console.print(f"  {i}. {backup.name}")
        
        if not Confirm.ask(f"\nRollback to [cyan]{backups[0].name}[/]?"):
            return False
        
        home = Path.home()
        for file in backups[0].iterdir():
            try:
                shutil.copy2(file, home / file.name)
                console.print(f"  [green]✓[/] Restored {file.name}")
            except IOError as e:
                console.print(f"  [red]✗[/] Failed: {file.name}")
        
        console.print("\n[bold green]✓ Rollback complete![/]")
        return True
    
    def list_profiles(self):
        profiles = self.profile_manager.list_profiles()
        
        if not profiles:
            console.print("[yellow]No profiles found. Create one by saving.[/]")
            return
        
        table = Table(title="[bold]Sync Profiles[/]")
        table.add_column("Name", style="cyan")
        table.add_column("Bin ID", style="dim")
        table.add_column("Created", style="green")
        table.add_column("Last Sync", style="yellow")
        
        for profile in profiles:
            table.add_row(
                profile.name,
                profile.bin_id[:12] + "..." if profile.bin_id else "N/A",
                profile.created_at[:10] if profile.created_at else "N/A",
                profile.last_sync[:16] if profile.last_sync else "Never"
            )
        
        console.print(table)


# ============================================================================
# Interactive UI
# ============================================================================

def show_banner():
    """Display the application banner."""
    console.clear()
    banner = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ██╗  ██╗ █████╗ ██╗     ██╗    ███████╗██╗   ██╗███╗   ██╗ ██████╗║
║   ██║ ██╔╝██╔══██╗██║     ██║    ██╔════╝╚██╗ ██╔╝████╗  ██║██╔════╝║
║   █████╔╝ ███████║██║     ██║    ███████╗ ╚████╔╝ ██╔██╗ ██║██║     ║
║   ██╔═██╗ ██╔══██║██║     ██║    ╚════██║  ╚██╔╝  ██║╚██╗██║██║     ║
║   ██║  ██╗██║  ██║███████╗██║    ███████║   ██║   ██║ ╚████║╚██████╗║
║   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝    ╚══════╝   ╚═╝   ╚═╝  ╚═══╝ ╚═════╝║
║                                                           ║
║          🔄 Kali Linux Configuration Sync Tool            ║
║                        v2.0.0                             ║
╚═══════════════════════════════════════════════════════════╝
"""
    console.print(Panel(
        Align.center(Text("🔄 KALI-SYNC", style="bold cyan") + Text("\n\nKali Linux Configuration Sync Tool", style="dim") + Text("\n\nv2.0.0", style="green")),
        border_style="cyan",
        padding=(1, 2)
    ))


def login_menu() -> Optional[str]:
    """Display login menu and return API key if successful."""
    console.print()
    console.print(Panel("[bold]Welcome! Please choose a login method:[/]", expand=False, border_style="blue"))
    console.print()
    console.print("  [cyan]1.[/] 🔐 Owner Login [dim](I know the password)[/]")
    console.print("  [cyan]2.[/] 🔑 Use My Own API Key [dim](I have a JSONBin.io key)[/]")
    console.print("  [cyan]3.[/] ❌ Exit")
    console.print()
    
    choice = Prompt.ask("Select option", choices=["1", "2", "3"], default="1")
    
    if choice == "1":
        # Owner login with encrypted key
        console.print()
        password = Prompt.ask("Enter owner password", password=True)
        try:
            api_key = decrypt_api_key(password)
            console.print("[bold green]✓ Login successful![/]")
            save_session(api_key, is_owner=True)
            return api_key
        except ValueError:
            console.print("[bold red]✗ Invalid password[/]")
            Prompt.ask("\nPress Enter to try again")
            return login_menu()
    
    elif choice == "2":
        # Guest with own API key
        console.print()
        console.print("[dim]Get your API key from https://jsonbin.io/[/]")
        api_key = Prompt.ask("Enter your JSONBin.io API key", password=True)
        if api_key.strip():
            console.print("[bold green]✓ API key accepted![/]")
            save_session(api_key, is_owner=False)
            return api_key
        else:
            console.print("[bold red]✗ API key cannot be empty[/]")
            Prompt.ask("\nPress Enter to try again")
            return login_menu()
    
    else:
        return None


def main_menu(sync: KaliSync) -> bool:
    """Display main menu. Returns False to exit."""
    console.print()
    console.print(Rule("[bold cyan]Main Menu[/]", style="cyan"))
    console.print()
    console.print("  [green]1.[/] 💾 Save Configuration [dim](Upload to cloud)[/]")
    console.print("  [green]2.[/] 📥 Restore Configuration [dim](Download from cloud)[/]")
    console.print("  [green]3.[/] 📋 List Stored Config [dim](View what's saved)[/]")
    console.print("  [green]4.[/] 📊 Show Differences [dim](Compare local vs cloud)[/]")
    console.print("  [green]5.[/] ↩️  Rollback [dim](Restore from backup)[/]")
    console.print("  [green]6.[/] 👤 Manage Profiles")
    console.print("  [green]7.[/] ⚙️  Settings")
    console.print("  [red]8.[/] 🚪 Logout & Exit")
    console.print()
    
    choice = Prompt.ask("Select option", choices=["1", "2", "3", "4", "5", "6", "7", "8"], default="1")
    
    if choice == "1":
        console.print()
        dry_run = Confirm.ask("Preview only (dry run)?", default=False)
        sync.save(dry_run=dry_run)
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "2":
        console.print()
        dry_run = Confirm.ask("Preview only (dry run)?", default=False)
        sync.restore(dry_run=dry_run)
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "3":
        console.print()
        sync.list_stored()
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "4":
        console.print()
        sync.show_diff()
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "5":
        console.print()
        sync.rollback()
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "6":
        profile_menu(sync)
    
    elif choice == "7":
        settings_menu()
    
    elif choice == "8":
        clear_session()
        console.print("\n[cyan]Goodbye! 👋[/]")
        return False
    
    return True


def profile_menu(sync: KaliSync):
    """Profile management menu."""
    console.print()
    console.print(Rule("[bold cyan]Profile Management[/]", style="cyan"))
    console.print()
    
    sync.list_profiles()
    
    console.print()
    console.print("  [cyan]1.[/] Switch Profile")
    console.print("  [cyan]2.[/] Back to Main Menu")
    console.print()
    
    choice = Prompt.ask("Select option", choices=["1", "2"], default="2")
    
    if choice == "1":
        new_profile = Prompt.ask("Enter profile name", default="default")
        sync.profile_name = new_profile
        console.print(f"[green]✓ Switched to profile: {new_profile}[/]")
        Prompt.ask("\n[dim]Press Enter to continue[/]")


def settings_menu():
    """Settings menu."""
    console.print()
    console.print(Rule("[bold cyan]Settings[/]", style="cyan"))
    console.print()
    console.print("  [cyan]1.[/] View Syncignore Patterns")
    console.print("  [cyan]2.[/] View Config Locations")
    console.print("  [cyan]3.[/] Generate New Encrypted Key")
    console.print("  [cyan]4.[/] Back to Main Menu")
    console.print()
    
    choice = Prompt.ask("Select option", choices=["1", "2", "3", "4"], default="4")
    
    if choice == "1":
        console.print()
        console.print("[bold]Syncignore Patterns (files that won't sync):[/]")
        for pattern in SENSITIVE_PATTERNS[:10]:
            console.print(f"  [dim]• {pattern}[/]")
        console.print(f"  [dim]... and more[/]")
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "2":
        console.print()
        table = Table(title="Configuration Locations")
        table.add_column("Setting", style="cyan")
        table.add_column("Path")
        table.add_row("Config Dir", str(CONFIG_DIR))
        table.add_row("Backup Dir", str(BACKUP_DIR))
        table.add_row("Syncignore", str(SYNCIGNORE_FILE))
        console.print(table)
        Prompt.ask("\n[dim]Press Enter to continue[/]")
    
    elif choice == "3":
        console.print()
        console.print("[bold]Generate New Encrypted API Key[/]")
        api_key = Prompt.ask("Enter API key to encrypt", password=True)
        password = Prompt.ask("Enter encryption password", password=True)
        password_confirm = Prompt.ask("Confirm password", password=True)
        
        if password != password_confirm:
            console.print("[bold red]Passwords don't match![/]")
        else:
            encrypted = encrypt_api_key(api_key, password)
            console.print("\n[green]✓ Encrypted key generated![/]")
            console.print(f"\n[yellow]ENCRYPTED_API_KEY = \"{encrypted}\"[/]")
            console.print("\n[dim]Replace the value in the script file.[/]")
        Prompt.ask("\n[dim]Press Enter to continue[/]")


def main():
    """Main entry point."""
    try:
        show_banner()
        
        # Login
        api_key = login_menu()
        if not api_key:
            console.print("\n[dim]Exiting...[/]")
            return
        
        # Create sync manager
        sync = KaliSync(api_key=api_key, profile="default")
        
        # Main loop
        while True:
            show_banner()
            console.print(f"[dim]Profile: {sync.profile_name}[/]")
            if not main_menu(sync):
                break
    
    except KeyboardInterrupt:
        console.print("\n\n[yellow]Interrupted. Goodbye! 👋[/]")
        clear_session()


if __name__ == "__main__":
    main()
