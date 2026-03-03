# chat_logic.py
# Este archivo contiene la lógica P2P, el cifrado y las funciones de ayuda.
# Actualizado para v3.0 con soporte mejorado de logging y sincronización

import socket
import json
import threading
import time
import logging
from typing import Dict, Any, Optional, List

# Configurar logging
logger = logging.getLogger(__name__)

# --- Importaciones de Cifrado (pyOpenSSL) ---
try:
    # Usamos pyOpenSSL para asegurar la compatibilidad con gevent y SSL
    from OpenSSL import SSL, crypto
    PYOPENSSL_AVAILABLE = True
    print("[CHAT_LOGIC] ✓ pyOpenSSL disponible")
except ImportError:
    PYOPENSSL_AVAILABLE = False
    print("[CHAT_LOGIC] ⚠️ pyOpenSSL no disponible")
    
# Importamos PyCryptodome para AES (necesario en el servidor)
try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    from Crypto.Random import get_random_bytes
    import base64
    CRYPTODOME_AVAILABLE = True
    print("[CHAT_LOGIC] ✓ PyCryptodome disponible")
except ImportError:
    CRYPTODOME_AVAILABLE = False
    print("[CHAT_LOGIC] ⚠️ PyCryptodome no disponible")

# Configuración
WEB_PORT = 13000

# ----------------------------------------------------------------------
# CLASES AUXILIARES
# ----------------------------------------------------------------------

class P2PClient:
    """
    Representa al cliente P2P local, conteniendo su identidad y la lista de peers.
    Actualizado para v3.0 con soporte de peer_id UUID.
    """
    def __init__(self, username: str, ip: str, peer_id: str = None, aes_key_hex: str = None):
        self.username = username
        self.ip = ip
        self.peer_id = peer_id  # UUID único del peer
        # Almacena la clave AES en formato HEX (como viene de app.py)
        self.aes_key_hex = aes_key_hex
        # Diccionario: {username_peer: {'ip': str, 'peer_id': str, 'port': int}}
        self.peers: Dict[str, Dict[str, Any]] = {}
        
        print(f"[P2PClient] Creado cliente para '{username}'")
        print(f"[P2PClient]    - IP: {ip}")
        print(f"[P2PClient]    - Peer ID: {peer_id}")
    
    def add_peer(self, username: str, ip: str, peer_id: str = None, port: int = WEB_PORT):
        """Añade o actualiza un peer en la lista."""
        self.peers[username] = {
            'ip': ip,
            'peer_id': peer_id,
            'port': port,
            'last_seen': time.time()
        }
        print(f"[P2PClient] Peer añadido/actualizado: {username} ({ip}:{port})")
        logger.info(f"Peer añadido: {username} @ {ip}")
    
    def remove_peer(self, username: str):
        """Elimina un peer de la lista."""
        if username in self.peers:
            peer_info = self.peers[username]
            del self.peers[username]
            print(f"[P2PClient] Peer eliminado: {username} ({peer_info.get('ip', 'N/A')})")
            logger.info(f"Peer eliminado: {username}")
    
    def get_peers(self) -> Dict[str, Dict[str, Any]]:
        """Retorna una copia de la lista de peers."""
        return self.peers.copy()
    
    def get_peer_by_id(self, peer_id: str) -> Optional[str]:
        """Busca un peer por su peer_id y retorna su username."""
        for username, info in self.peers.items():
            if info.get('peer_id') == peer_id:
                return username
        return None
    
    def cleanup_stale_peers(self, timeout: int = 60):
        """Elimina peers inactivos que no se han visto en 'timeout' segundos."""
        current_time = time.time()
        stale_peers = []
        
        for username, info in self.peers.items():
            last_seen = info.get('last_seen', 0)
            if current_time - last_seen > timeout:
                stale_peers.append(username)
        
        for username in stale_peers:
            self.remove_peer(username)
            print(f"[P2PClient] Peer obsoleto eliminado: {username}")
        
        return len(stale_peers)

# ----------------------------------------------------------------------
# FUNCIONES DE CIFRADO
# ----------------------------------------------------------------------

def encrypt_message_aes(message: str, aes_key_hex: str) -> str:
    """
    Cifra un mensaje usando AES-256-CBC.
    
    Args:
        message: Mensaje en texto plano
        aes_key_hex: Clave AES en formato hexadecimal
    
    Returns:
        Mensaje cifrado en Base64
    """
    if not CRYPTODOME_AVAILABLE:
        print("[ENCRYPT] ⚠️ PyCryptodome no disponible, mensaje sin cifrar")
        logger.warning("Intentando cifrar sin PyCryptodome")
        return message
    
    try:
        # Convertir clave hex a bytes
        aes_key = bytes.fromhex(aes_key_hex)
        
        # Generar IV aleatorio
        iv = get_random_bytes(16)
        
        # Crear cifrador AES
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        
        # Cifrar mensaje (con padding)
        message_bytes = message.encode('utf-8')
        padded_message = pad(message_bytes, AES.block_size)
        ciphertext = cipher.encrypt(padded_message)
        
        # Combinar IV + ciphertext y codificar en Base64
        encrypted = base64.b64encode(iv + ciphertext).decode('utf-8')
        
        print(f"[ENCRYPT] Mensaje cifrado ({len(message)} -> {len(encrypted)} bytes)")
        return encrypted
    
    except Exception as e:
        print(f"[ENCRYPT] ❌ Error cifrando mensaje: {e}")
        logger.error(f"Error cifrando mensaje: {e}")
        return message

def decrypt_message_aes(encrypted_message: str, aes_key_hex: str) -> str:
    """
    Descifra un mensaje AES-256-CBC.
    
    Args:
        encrypted_message: Mensaje cifrado en Base64
        aes_key_hex: Clave AES en formato hexadecimal
    
    Returns:
        Mensaje en texto plano
    """
    if not CRYPTODOME_AVAILABLE:
        print("[DECRYPT] ⚠️ PyCryptodome no disponible, retornando mensaje original")
        logger.warning("Intentando descifrar sin PyCryptodome")
        return encrypted_message
    
    try:
        # Convertir clave hex a bytes
        aes_key = bytes.fromhex(aes_key_hex)
        
        # Decodificar Base64
        encrypted_data = base64.b64decode(encrypted_message)
        
        # Extraer IV (primeros 16 bytes) y ciphertext
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]
        
        # Crear descifrador AES
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        
        # Descifrar y quitar padding
        padded_message = cipher.decrypt(ciphertext)
        message_bytes = unpad(padded_message, AES.block_size)
        message = message_bytes.decode('utf-8')
        
        print(f"[DECRYPT] Mensaje descifrado ({len(encrypted_message)} -> {len(message)} bytes)")
        return message
    
    except Exception as e:
        print(f"[DECRYPT] ❌ Error descifrando mensaje: {e}")
        logger.error(f"Error descifrando mensaje: {e}")
        return encrypted_message

# ----------------------------------------------------------------------
# FUNCIONES DE VALIDACIÓN
# ----------------------------------------------------------------------

def validate_username(username: str) -> tuple[bool, str]:
    """
    Valida un nombre de usuario.
    
    Returns:
        (es_valido, mensaje_error)
    """
    if not username or not username.strip():
        return False, "El nombre de usuario no puede estar vacío"
    
    username = username.strip()
    
    if len(username) < 3:
        return False, "El nombre debe tener al menos 3 caracteres"
    
    if len(username) > 20:
        return False, "El nombre no puede tener más de 20 caracteres"
    
    # Caracteres permitidos: letras, números, guiones y guiones bajos
    import re
    if not re.match(r'^[a-zA-Z0-9_-]+$', username):
        return False, "El nombre solo puede contener letras, números, guiones y guiones bajos"
    
    return True, ""

def validate_peer_data(peer_data: dict) -> bool:
    """
    Valida que los datos de un peer sean correctos.
    
    Args:
        peer_data: Diccionario con datos del peer
    
    Returns:
        True si los datos son válidos
    """
    required_fields = ['username', 'ip', 'peer_id']
    
    for field in required_fields:
        if field not in peer_data:
            print(f"[VALIDATE] ❌ Campo requerido faltante: {field}")
            return False
    
    # Validar IP
    ip = peer_data['ip']
    if not validate_ip(ip):
        print(f"[VALIDATE] ❌ IP inválida: {ip}")
        return False
    
    # Validar peer_id (debe ser UUID válido)
    peer_id = peer_data['peer_id']
    if not peer_id or len(peer_id) != 36:  # UUID tiene 36 caracteres con guiones
        print(f"[VALIDATE] ❌ peer_id inválido: {peer_id}")
        return False
    
    return True

def validate_ip(ip: str) -> bool:
    """
    Valida que una IP sea válida y no sea local/APIPA.
    
    Args:
        ip: Dirección IP a validar
    
    Returns:
        True si la IP es válida
    """
    if not ip:
        return False
    
    # No permitir IPs locales ni APIPA
    if ip.startswith('127.') or ip.startswith('169.254.'):
        return False
    
    # Validar formato de IP
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    
    try:
        for part in parts:
            num = int(part)
            if num < 0 or num > 255:
                return False
    except ValueError:
        return False
    
    return True

# ----------------------------------------------------------------------
# FUNCIONES DE FORMATEO Y UTILIDADES
# ----------------------------------------------------------------------

def format_peer_list(peers: Dict[str, Dict[str, Any]]) -> str:
    """
    Formatea la lista de peers para mostrar en consola.
    
    Args:
        peers: Diccionario de peers
    
    Returns:
        String formateado con la lista
    """
    if not peers:
        return "No hay peers conectados"
    
    output = f"Peers conectados ({len(peers)}):\n"
    for i, (username, info) in enumerate(peers.items(), 1):
        ip = info.get('ip', 'N/A')
        port = info.get('port', WEB_PORT)
        peer_id = info.get('peer_id', 'N/A')[:8] if info.get('peer_id') else 'N/A'
        output += f"  {i}. {username} ({ip}:{port}) [ID: {peer_id}...]\n"
    
    return output

def serialize_peer_data(peers: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Serializa datos de peers para envío por red.
    
    Args:
        peers: Diccionario de peers
    
    Returns:
        Lista de diccionarios serializables
    """
    serialized = []
    
    for username, info in peers.items():
        try:
            peer_dict = {
                'username': str(username),
                'ip': str(info['ip']),
                'port': int(info.get('port', WEB_PORT)),
                'peer_id': str(info.get('peer_id', '')),
                'last_seen': float(info.get('last_seen', time.time()))
            }
            serialized.append(peer_dict)
        except (ValueError, TypeError, KeyError) as e:
            print(f"[SERIALIZE] ⚠️ Error serializando peer {username}: {e}")
            continue
    
    return serialized

def get_timestamp() -> str:
    """Retorna timestamp formateado para logs."""
    from datetime import datetime
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

# ----------------------------------------------------------------------
# FUNCIONES DE DEBUG
# ----------------------------------------------------------------------

def print_system_info():
    """Imprime información del sistema y dependencias."""
    print("\n" + "="*60)
    print("[CHAT_LOGIC] Información del Sistema")
    print("="*60)
    print(f"[CHAT_LOGIC] pyOpenSSL: {'✓ Disponible' if PYOPENSSL_AVAILABLE else '✗ No disponible'}")
    print(f"[CHAT_LOGIC] PyCryptodome: {'✓ Disponible' if CRYPTODOME_AVAILABLE else '✗ No disponible'}")
    print(f"[CHAT_LOGIC] Puerto Web: {WEB_PORT}")
    print("="*60 + "\n")

def debug_peer_state(client: P2PClient):
    """Imprime el estado actual del cliente P2P."""
    print("\n" + "="*60)
    print(f"[DEBUG] Estado de P2PClient '{client.username}'")
    print("="*60)
    print(f"Username: {client.username}")
    print(f"IP: {client.ip}")
    print(f"Peer ID: {client.peer_id}")
    print(f"Total de peers: {len(client.peers)}")
    if client.peers:
        print("\nPeers conectados:")
        print(format_peer_list(client.peers))
    else:
        print("\nNo hay peers conectados")
    print("="*60 + "\n")

# ----------------------------------------------------------------------
# INICIALIZACIÓN
# ----------------------------------------------------------------------

print("[CHAT_LOGIC] ✓ Módulo chat_logic.py cargado correctamente")
logger.info("Módulo chat_logic.py inicializado")

# Imprimir información del sistema al cargar
if __name__ == '__main__':
    print_system_info()
