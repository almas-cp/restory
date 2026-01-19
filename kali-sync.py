#!/usr/bin/env python3
"""
Kali Linux System Configuration Sync Tool
==========================================
Sync system configurations across multiple devices using JSONBin.io API.

Usage:
    python kali-sync.py --save              # Save current config to JSONBin
    python kali-sync.py --restore           # Restore config from JSONBin
    python kali-sync.py --dry-run           # Show what would be synced
    python kali-sync.py --list              # List what's currently stored
    python kali-sync.py --diff              # Show what changed since last sync
    python kali-sync.py --rollback          # Rollback to previous sync state

Author: kali-sync
Version: 1.0.0
Repository: https://github.com/your-repo/restory
"""

import argparse
import base64
import gzip
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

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
        print(f"Installing missing packages: {', '.join(missing)}")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q"] + missing)

install_dependencies()

import requests
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.tree import Tree
from rich import print as rprint
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ============================================================================
# Configuration Constants
# ============================================================================

JSONBIN_API_URL = "https://api.jsonbin.io/v3/b"
APP_NAME = "kali-sync"
VERSION = "1.0.0"
CONFIG_DIR = Path.home() / ".config" / APP_NAME
BACKUP_DIR = CONFIG_DIR / "backups"
SYNCIGNORE_FILE = Path.home() / ".syncignore"

# Encryption constants
CRYPTO_SALT = b"kali-sync-v1-salt-2024"
CRYPTO_ITERATIONS = 480000

# ============================================================================
# ENCRYPTED API KEY - Decrypted at runtime with password
# ============================================================================
# To update this key, run: python kali-sync.py --encrypt-key
ENCRYPTED_API_KEY = "Z0FBQUFBQnBiZy1leEx5Qy04ZV9lMTRIb3NnRTNwLUlfMmpqWG1HOEpTWUdOUjl2NWFDMGoySFpNdjVDbS1XR3UzOHJwSFN3R0x5TnJqWXJMX3VfZHNzUmxONFRHeFBlVmttNmwxVFhHTHNNTENKc3kwZG1fLW9Yem9Db2tVaDF2WnRJdjlpMXM1NGQ="

# Default dotfiles to sync
DEFAULT_DOTFILES = [
    ".bashrc",
    ".zshrc",
    ".vimrc",
    ".profile",
    ".bash_aliases",
    ".bash_profile",
    ".gitconfig",
    ".tmux.conf",
    ".nanorc",
    ".screenrc",
]

# Default config directories to sync
DEFAULT_CONFIG_DIRS = [
    "nvim",
    "tmux",
    "htop",
    "neofetch",
    "fish",
    "terminator",
    "alacritty",
    "kitty",
]

# Sensitive files/patterns to NEVER sync
SENSITIVE_PATTERNS = [
    ".ssh/id_*",
    ".ssh/known_hosts",
    ".gnupg/",
    ".password-store/",
    "**/secrets*",
    "**/*password*",
    "**/*token*",
    "**/*credential*",
    ".env",
    ".netrc",
    ".npmrc",
    ".pypirc",
]

# ============================================================================
# Logging Setup
# ============================================================================

console = Console()

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(console=console, rich_tracebacks=True)]
)
logger = logging.getLogger(APP_NAME)


# ============================================================================
# Encryption/Decryption Functions
# ============================================================================

def derive_key(password: str) -> bytes:
    """Derive a Fernet-compatible key from a password."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CRYPTO_SALT,
        iterations=CRYPTO_ITERATIONS,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key


def encrypt_api_key(api_key: str, password: str) -> str:
    """Encrypt an API key using password-based encryption."""
    key = derive_key(password)
    fernet = Fernet(key)
    encrypted = fernet.encrypt(api_key.encode())
    return base64.urlsafe_b64encode(encrypted).decode()


def decrypt_api_key(password: str) -> str:
    """Decrypt the stored API key using the provided password."""
    try:
        key = derive_key(password)
        fernet = Fernet(key)
        raw_encrypted = base64.urlsafe_b64decode(ENCRYPTED_API_KEY.encode())
        decrypted = fernet.decrypt(raw_encrypted)
        return decrypted.decode()
    except Exception as e:
        raise ValueError("Decryption failed: Invalid password or corrupted data") from e


def get_api_key(password: str = None) -> str:
    """Get the API key, either from env var or by decrypting the stored key."""
    # First check environment variable
    api_key = os.environ.get("JSONBIN_API_KEY")
    if api_key:
        return api_key
    
    # Decrypt from stored encrypted key
    if password is None:
        console.print("[bold cyan]🔐 API Key Required[/]")
        password = Prompt.ask("Enter decryption password", password=True)
    
    try:
        api_key = decrypt_api_key(password)
        console.print("[green]✓ API key decrypted successfully[/]\n")
        return api_key
    except ValueError as e:
        console.print(f"[bold red]Error:[/] {e}")
        console.print("\n[yellow]Wrong password or corrupted encrypted key.[/]")
        sys.exit(1)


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
        """Create a new bin with the given data. Returns bin ID."""
        try:
            headers = {**self.headers, "X-Bin-Name": name}
            response = requests.post(
                JSONBIN_API_URL,
                json=data,
                headers=headers,
                timeout=60
            )
            response.raise_for_status()
            result = response.json()
            return result.get("metadata", {}).get("id")
        except requests.RequestException as e:
            logger.error(f"Failed to create bin: {e}")
            return None
    
    def update_bin(self, bin_id: str, data: dict) -> bool:
        """Update an existing bin with new data."""
        try:
            response = requests.put(
                f"{JSONBIN_API_URL}/{bin_id}",
                json=data,
                headers=self.headers,
                timeout=60
            )
            response.raise_for_status()
            return True
        except requests.RequestException as e:
            logger.error(f"Failed to update bin: {e}")
            return False
    
    def get_bin(self, bin_id: str) -> Optional[dict]:
        """Get data from a bin."""
        try:
            response = requests.get(
                f"{JSONBIN_API_URL}/{bin_id}/latest",
                headers=self.headers,
                timeout=60
            )
            response.raise_for_status()
            result = response.json()
            return result.get("record")
        except requests.RequestException as e:
            logger.error(f"Failed to get bin: {e}")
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
        """Load patterns from .syncignore file."""
        if SYNCIGNORE_FILE.exists():
            with open(SYNCIGNORE_FILE, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.patterns.append(line)
    
    def should_ignore(self, path: Path) -> bool:
        """Check if a path should be ignored."""
        import fnmatch
        path_str = str(path)
        for pattern in self.patterns:
            if fnmatch.fnmatch(path_str, pattern):
                return True
            if fnmatch.fnmatch(path.name, pattern):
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
        self._load_profiles()
    
    def _load_profiles(self):
        """Load profiles from file."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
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
        """Save profiles to file."""
        data = {}
        for name, profile in self.profiles.items():
            data[name] = {
                "bin_id": profile.bin_id,
                "created_at": profile.created_at,
                "last_sync": profile.last_sync
            }
        with open(self.profiles_file, "w") as f:
            json.dump(data, f, indent=2)
    
    def get_profile(self, name: str) -> Optional[SyncProfile]:
        """Get a profile by name."""
        return self.profiles.get(name)
    
    def create_profile(self, name: str, bin_id: str) -> SyncProfile:
        """Create a new profile."""
        profile = SyncProfile(
            name=name,
            bin_id=bin_id,
            created_at=datetime.now().isoformat()
        )
        self.profiles[name] = profile
        self._save_profiles()
        return profile
    
    def update_last_sync(self, name: str):
        """Update the last sync timestamp for a profile."""
        if name in self.profiles:
            self.profiles[name].last_sync = datetime.now().isoformat()
            self._save_profiles()
    
    def list_profiles(self) -> list[SyncProfile]:
        """List all profiles."""
        return list(self.profiles.values())


# ============================================================================
# System Data Collectors
# ============================================================================

def get_hostname() -> str:
    """Get the system hostname."""
    try:
        return subprocess.check_output(["hostname"], text=True).strip()
    except subprocess.SubprocessError:
        return "unknown"


def get_installed_packages() -> dict:
    """Get list of installed packages."""
    packages = {"apt": [], "dpkg_manual": []}
    
    try:
        # Get apt installed packages
        result = subprocess.run(
            ["apt-mark", "showmanual"],
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode == 0:
            packages["apt"] = result.stdout.strip().split("\n")
    except (subprocess.SubprocessError, FileNotFoundError):
        logger.warning("Could not get apt packages list")
    
    return packages


def get_pip_packages() -> list[str]:
    """Get list of pip installed packages."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "freeze"],
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode == 0:
            return result.stdout.strip().split("\n")
    except subprocess.SubprocessError:
        logger.warning("Could not get pip packages list")
    return []


def get_git_config() -> dict:
    """Get git global configuration."""
    config = {}
    try:
        result = subprocess.run(
            ["git", "config", "--global", "--list"],
            capture_output=True,
            text=True,
            timeout=30
        )
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                if "=" in line:
                    key, value = line.split("=", 1)
                    config[key] = value
    except (subprocess.SubprocessError, FileNotFoundError):
        logger.warning("Could not get git config")
    return config


def get_aliases() -> list[str]:
    """Extract aliases from shell config files."""
    aliases = []
    alias_files = [".bashrc", ".zshrc", ".bash_aliases"]
    
    for alias_file in alias_files:
        filepath = Path.home() / alias_file
        if filepath.exists():
            try:
                with open(filepath, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("alias "):
                            aliases.append(line)
            except IOError:
                continue
    
    return list(set(aliases))


def get_env_vars() -> dict:
    """Get custom environment variables from shell configs."""
    env_vars = {}
    env_files = [".bashrc", ".zshrc", ".profile", ".bash_profile"]
    
    for env_file in env_files:
        filepath = Path.home() / env_file
        if filepath.exists():
            try:
                with open(filepath, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("export ") and "=" in line:
                            # Parse export VAR=value
                            var_part = line[7:]  # Remove "export "
                            if "=" in var_part:
                                key, value = var_part.split("=", 1)
                                # Skip sensitive vars
                                if not any(s in key.lower() for s in ["password", "secret", "token", "key", "credential"]):
                                    env_vars[key] = value
            except IOError:
                continue
    
    return env_vars


def compress_content(content: str) -> str:
    """Compress content using gzip and encode as base64."""
    compressed = gzip.compress(content.encode("utf-8"))
    return base64.b64encode(compressed).decode("ascii")


def decompress_content(compressed: str) -> str:
    """Decompress base64-encoded gzip content."""
    raw = base64.b64decode(compressed.encode("ascii"))
    return gzip.decompress(raw).decode("utf-8")


def calculate_checksum(data: dict) -> str:
    """Calculate MD5 checksum of data."""
    json_str = json.dumps(data, sort_keys=True)
    return hashlib.md5(json_str.encode()).hexdigest()


# ============================================================================
# Sync Operations
# ============================================================================

class KaliSync:
    """Main sync manager class."""
    
    def __init__(self, profile: str = "default", password: str = None):
        self.profile_name = profile
        self.api_key = get_api_key(password)
        
        self.client = JSONBinClient(self.api_key)
        self.profile_manager = ProfileManager()
        self.sync_ignore = SyncIgnore()
        
        # Ensure directories exist
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    
    def collect_dotfiles(self) -> dict[str, str]:
        """Collect dotfile contents."""
        dotfiles = {}
        home = Path.home()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console
        ) as progress:
            task = progress.add_task("Collecting dotfiles...", total=len(DEFAULT_DOTFILES))
            
            for dotfile in DEFAULT_DOTFILES:
                filepath = home / dotfile
                if filepath.exists() and filepath.is_file():
                    if not self.sync_ignore.should_ignore(filepath):
                        try:
                            content = filepath.read_text()
                            # Compress if larger than 1KB
                            if len(content) > 1024:
                                dotfiles[dotfile] = {
                                    "compressed": True,
                                    "content": compress_content(content)
                                }
                            else:
                                dotfiles[dotfile] = {
                                    "compressed": False,
                                    "content": content
                                }
                        except IOError as e:
                            logger.warning(f"Could not read {dotfile}: {e}")
                progress.update(task, advance=1)
        
        return dotfiles
    
    def collect_config_dirs(self) -> dict[str, dict]:
        """Collect config directory contents."""
        config_dirs = {}
        config_base = Path.home() / ".config"
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console
        ) as progress:
            task = progress.add_task("Collecting config dirs...", total=len(DEFAULT_CONFIG_DIRS))
            
            for config_dir in DEFAULT_CONFIG_DIRS:
                dir_path = config_base / config_dir
                if dir_path.exists() and dir_path.is_dir():
                    config_dirs[config_dir] = {}
                    try:
                        for file_path in dir_path.rglob("*"):
                            if file_path.is_file():
                                if self.sync_ignore.should_ignore(file_path):
                                    continue
                                rel_path = str(file_path.relative_to(dir_path))
                                try:
                                    content = file_path.read_text()
                                    if len(content) > 1024:
                                        config_dirs[config_dir][rel_path] = {
                                            "compressed": True,
                                            "content": compress_content(content)
                                        }
                                    else:
                                        config_dirs[config_dir][rel_path] = {
                                            "compressed": False,
                                            "content": content
                                        }
                                except (IOError, UnicodeDecodeError):
                                    continue
                    except PermissionError:
                        logger.warning(f"Permission denied for {config_dir}")
                progress.update(task, advance=1)
        
        return config_dirs
    
    def collect_all_data(self) -> SyncData:
        """Collect all system data for syncing."""
        console.print(Panel("[bold cyan]Collecting System Configuration[/]", expand=False))
        
        # Collect all data
        packages = get_installed_packages()
        dotfiles = self.collect_dotfiles()
        config_dirs = self.collect_config_dirs()
        aliases = get_aliases()
        env_vars = get_env_vars()
        pip_packages = get_pip_packages()
        git_config = get_git_config()
        
        # Create sync data object
        data = SyncData(
            profile=self.profile_name,
            timestamp=datetime.now().isoformat(),
            hostname=get_hostname(),
            checksum="",
            packages=packages,
            dotfiles=dotfiles,
            config_dirs=config_dirs,
            aliases=aliases,
            env_vars=env_vars,
            pip_packages=pip_packages,
            git_config=git_config,
        )
        
        # Calculate checksum
        data.checksum = calculate_checksum(data.to_dict())
        
        return data
    
    def save(self, dry_run: bool = False) -> bool:
        """Save current configuration to JSONBin."""
        sync_data = self.collect_all_data()
        
        if dry_run:
            self._show_sync_summary(sync_data, "Would be saved")
            return True
        
        profile = self.profile_manager.get_profile(self.profile_name)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Uploading to JSONBin...", total=None)
            
            if profile and profile.bin_id:
                # Update existing bin
                success = self.client.update_bin(profile.bin_id, sync_data.to_dict())
                if success:
                    self.profile_manager.update_last_sync(self.profile_name)
                    progress.update(task, description="[green]Upload complete!")
            else:
                # Create new bin
                bin_id = self.client.create_bin(sync_data.to_dict(), f"kali-sync-{self.profile_name}")
                if bin_id:
                    self.profile_manager.create_profile(self.profile_name, bin_id)
                    self.profile_manager.update_last_sync(self.profile_name)
                    progress.update(task, description="[green]Upload complete!")
                    success = True
                else:
                    success = False
        
        if success:
            self._show_sync_summary(sync_data, "Saved")
            console.print("[bold green]✓ Configuration saved successfully![/]")
            return True
        else:
            console.print("[bold red]✗ Failed to save configuration[/]")
            return False
    
    def restore(self, dry_run: bool = False) -> bool:
        """Restore configuration from JSONBin."""
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[bold red]Error:[/] No saved configuration found for profile '{self.profile_name}'")
            console.print("\n[yellow]Available profiles:[/]")
            for p in self.profile_manager.list_profiles():
                console.print(f"  • {p.name}")
            return False
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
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
        
        # Confirm before applying
        if not Confirm.ask("\n[yellow]Apply these changes?[/]"):
            console.print("[dim]Restore cancelled[/]")
            return False
        
        # Create backup before applying
        self._create_backup()
        
        # Apply changes
        self._apply_dotfiles(sync_data.dotfiles)
        self._apply_config_dirs(sync_data.config_dirs)
        self._apply_git_config(sync_data.git_config)
        
        console.print("\n[bold green]✓ Configuration restored successfully![/]")
        console.print("[dim]Note: Package installation requires manual intervention for safety.[/]")
        console.print("[dim]Run with --list to see packages to install.[/]")
        
        return True
    
    def _create_backup(self):
        """Create a backup of current config before restore."""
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
        """Apply dotfiles to home directory."""
        home = Path.home()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console
        ) as progress:
            task = progress.add_task("Applying dotfiles...", total=len(dotfiles))
            
            for name, data in dotfiles.items():
                filepath = home / name
                try:
                    content = data.get("content", "")
                    if data.get("compressed"):
                        content = decompress_content(content)
                    filepath.write_text(content)
                    logger.info(f"Applied {name}")
                except IOError as e:
                    logger.error(f"Failed to apply {name}: {e}")
                progress.update(task, advance=1)
    
    def _apply_config_dirs(self, config_dirs: dict):
        """Apply config directories."""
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
                except IOError as e:
                    logger.error(f"Failed to apply {rel_path}: {e}")
    
    def _apply_git_config(self, git_config: dict):
        """Apply git global configuration."""
        for key, value in git_config.items():
            try:
                subprocess.run(
                    ["git", "config", "--global", key, value],
                    capture_output=True,
                    timeout=30
                )
            except subprocess.SubprocessError:
                logger.warning(f"Failed to set git config: {key}")
    
    def _show_sync_summary(self, sync_data: SyncData, action: str):
        """Display a summary of sync data."""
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
        console.print(f"[dim]Checksum: {sync_data.checksum}[/]")
    
    def list_stored(self) -> bool:
        """List what's currently stored in JSONBin."""
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[bold red]Error:[/] No saved configuration found for profile '{self.profile_name}'")
            return False
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Fetching stored configuration...", total=None)
            data = self.client.get_bin(profile.bin_id)
            progress.update(task, description="[green]Fetch complete!")
        
        if not data:
            console.print("[bold red]✗ Failed to fetch configuration[/]")
            return False
        
        sync_data = SyncData.from_dict(data)
        
        # Show tree view of stored data
        tree = Tree("[bold cyan]Stored Configuration[/]")
        
        # Packages
        pkg_branch = tree.add("📦 [bold]Packages[/]")
        apt_pkgs = sync_data.packages.get("apt", [])
        pkg_branch.add(f"APT: {len(apt_pkgs)} packages")
        if apt_pkgs[:5]:
            for pkg in apt_pkgs[:5]:
                pkg_branch.add(f"  • {pkg}")
            if len(apt_pkgs) > 5:
                pkg_branch.add(f"  [dim]... and {len(apt_pkgs) - 5} more[/]")
        
        # Dotfiles
        dot_branch = tree.add("📄 [bold]Dotfiles[/]")
        for dotfile in sync_data.dotfiles.keys():
            dot_branch.add(f"• {dotfile}")
        
        # Config directories
        conf_branch = tree.add("📁 [bold]Config Directories[/]")
        for config_dir, files in sync_data.config_dirs.items():
            conf_branch.add(f"• {config_dir}/ ({len(files)} files)")
        
        # Pip packages
        pip_branch = tree.add("🐍 [bold]Pip Packages[/]")
        pip_branch.add(f"{len(sync_data.pip_packages)} packages")
        
        # Git config
        git_branch = tree.add("🔧 [bold]Git Config[/]")
        for key in list(sync_data.git_config.keys())[:5]:
            git_branch.add(f"• {key}")
        
        console.print(tree)
        console.print(f"\n[dim]Last synced: {profile.last_sync}[/]")
        
        return True
    
    def show_diff(self) -> bool:
        """Show differences between local and stored configuration."""
        profile = self.profile_manager.get_profile(self.profile_name)
        
        if not profile or not profile.bin_id:
            console.print(f"[bold red]Error:[/] No saved configuration found for profile '{self.profile_name}'")
            return False
        
        # Get stored data
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Comparing configurations...", total=None)
            stored_data = self.client.get_bin(profile.bin_id)
            progress.update(task, description="[green]Comparison complete!")
        
        if not stored_data:
            console.print("[bold red]✗ Failed to fetch stored configuration[/]")
            return False
        
        stored = SyncData.from_dict(stored_data)
        current = self.collect_all_data()
        
        console.print(Panel("[bold cyan]Configuration Differences[/]", expand=False))
        
        # Compare checksums
        if stored.checksum == current.checksum:
            console.print("[green]✓ Configurations are identical (same checksum)[/]")
            return True
        
        console.print("[yellow]⚠ Configurations differ[/]")
        
        # Compare packages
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
        
        # Compare dotfiles
        stored_dots = set(stored.dotfiles.keys())
        current_dots = set(current.dotfiles.keys())
        
        new_dots = current_dots - stored_dots
        removed_dots = stored_dots - current_dots
        
        if new_dots or removed_dots:
            console.print("\n[bold]Dotfile Changes:[/]")
            for dot in new_dots:
                console.print(f"  [green]+ {dot}[/]")
            for dot in removed_dots:
                console.print(f"  [red]- {dot}[/]")
        
        return True
    
    def rollback(self) -> bool:
        """Rollback to a previous backup."""
        backups = sorted(BACKUP_DIR.iterdir(), reverse=True) if BACKUP_DIR.exists() else []
        
        if not backups:
            console.print("[bold red]Error:[/] No backups found")
            return False
        
        console.print("[bold cyan]Available Backups:[/]")
        for i, backup in enumerate(backups[:10], 1):
            console.print(f"  {i}. {backup.name}")
        
        # For simplicity, rollback to most recent
        if not Confirm.ask(f"\nRollback to [cyan]{backups[0].name}[/]?"):
            return False
        
        backup_path = backups[0]
        home = Path.home()
        
        for file in backup_path.iterdir():
            try:
                shutil.copy2(file, home / file.name)
                console.print(f"  [green]✓[/] Restored {file.name}")
            except IOError as e:
                console.print(f"  [red]✗[/] Failed to restore {file.name}: {e}")
        
        console.print("\n[bold green]✓ Rollback complete![/]")
        return True
    
    def list_profiles(self):
        """List all sync profiles."""
        profiles = self.profile_manager.list_profiles()
        
        if not profiles:
            console.print("[yellow]No profiles found. Create one with --save[/]")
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
# Key Management Commands
# ============================================================================

def encrypt_new_key():
    """Interactive command to encrypt a new API key."""
    console.print(Panel("[bold cyan]🔐 API Key Encryption Utility[/]", expand=False))
    
    api_key = Prompt.ask("Enter API key to encrypt", password=True)
    password = Prompt.ask("Enter encryption password", password=True)
    password_confirm = Prompt.ask("Confirm password", password=True)
    
    if password != password_confirm:
        console.print("[bold red]Error:[/] Passwords don't match!")
        return
    
    encrypted = encrypt_api_key(api_key, password)
    
    console.print("\n[bold green]✓ Encrypted API key generated![/]\n")
    console.print("[yellow]Update the ENCRYPTED_API_KEY variable in this script with:[/]")
    console.print(f'\nENCRYPTED_API_KEY = "{encrypted}"')
    console.print("\n[dim]Copy the line above and replace the existing ENCRYPTED_API_KEY value.[/]")


def test_decryption():
    """Test decryption of the stored API key."""
    console.print(Panel("[bold cyan]🔐 Testing API Key Decryption[/]", expand=False))
    
    password = Prompt.ask("Enter decryption password", password=True)
    
    try:
        api_key = decrypt_api_key(password)
        console.print("\n[bold green]✓ Decryption successful![/]")
        # Show partial key for verification
        if len(api_key) > 30:
            console.print(f"   API Key: {api_key[:15]}...{api_key[-10:]}")
        else:
            console.print(f"   API Key: {api_key[:10]}...")
    except ValueError as e:
        console.print(f"\n[bold red]✗ {e}[/]")


# ============================================================================
# Main Entry Point
# ============================================================================

def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Kali Linux System Configuration Sync Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --save                    Save current config to JSONBin
  %(prog)s --restore                 Restore config from JSONBin
  %(prog)s --save --profile work     Save to 'work' profile
  %(prog)s --dry-run --save          Preview what would be saved
  %(prog)s --list                    List stored configuration
  %(prog)s --diff                    Show differences from stored config
  %(prog)s --rollback                Rollback to previous backup
  %(prog)s --profiles                List all sync profiles
  %(prog)s --encrypt-key             Encrypt a new API key
  %(prog)s --test-key                Test decryption of stored key

Authentication:
  The API key is stored encrypted in this script.
  You will be prompted for the decryption password on each run.
  Alternatively, set JSONBIN_API_KEY environment variable to skip decryption.
        """
    )
    
    # Mode arguments (mutually exclusive)
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--save", action="store_true", help="Save current config to JSONBin")
    mode_group.add_argument("--restore", action="store_true", help="Restore config from JSONBin")
    mode_group.add_argument("--list", action="store_true", help="List stored configuration")
    mode_group.add_argument("--diff", action="store_true", help="Show differences from stored config")
    mode_group.add_argument("--rollback", action="store_true", help="Rollback to previous backup")
    mode_group.add_argument("--profiles", action="store_true", help="List all sync profiles")
    mode_group.add_argument("--encrypt-key", action="store_true", help="Encrypt a new API key")
    mode_group.add_argument("--test-key", action="store_true", help="Test decryption of stored key")
    
    # Optional arguments
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without applying")
    parser.add_argument("--profile", type=str, default="default", help="Profile name (default: 'default')")
    parser.add_argument("--password", "-p", type=str, help="Decryption password (for non-interactive use)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logger.setLevel(logging.DEBUG)
    
    # Show banner
    console.print(Panel.fit(
        f"[bold cyan]🔄 Kali-Sync v{VERSION}[/]\n[dim]System Configuration Sync Tool[/]",
        border_style="cyan"
    ))
    
    # Handle key management commands (don't need full init)
    if args.encrypt_key:
        encrypt_new_key()
        return
    
    if args.test_key:
        test_decryption()
        return
    
    # Handle profiles command separately (doesn't need API key)
    if args.profiles:
        pm = ProfileManager()
        sync = KaliSync.__new__(KaliSync)
        sync.profile_manager = pm
        sync.list_profiles()
        return
    
    try:
        sync = KaliSync(profile=args.profile, password=args.password)
        
        if args.save:
            sync.save(dry_run=args.dry_run)
        elif args.restore:
            sync.restore(dry_run=args.dry_run)
        elif args.list:
            sync.list_stored()
        elif args.diff:
            sync.show_diff()
        elif args.rollback:
            sync.rollback()
            
    except KeyboardInterrupt:
        console.print("\n[yellow]Operation cancelled by user[/]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Error:[/] {e}")
        if args.verbose:
            console.print_exception()
        sys.exit(1)


if __name__ == "__main__":
    main()
