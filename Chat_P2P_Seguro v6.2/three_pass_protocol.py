"""
Three-Pass Protocol (Shamir Three-Pass Protocol)
================================================

Implementación segura del protocolo de cifrado Three-Pass para intercambio
de mensajes sin compartir claves. Basado en operaciones conmutativas.

El protocolo funciona en 3 pasos:
1. Alice cifra el mensaje M con su clave: C1 = encrypt_A(M)
2. Bob cifra C1 con su clave: C2 = encrypt_B(C1)
3. Alice descifra C2 con su clave: C3 = decrypt_A(C2) = encrypt_B(M)
4. Bob descifra C3 con su clave: M = decrypt_B(C3) = M

Autor: Guardianes H.E.
Versión: 1.1 (CORREGIDO)
"""

import os
import hashlib
import hmac
import base64
import json
import time
import secrets
from typing import Tuple, Dict, Any
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# Configuración de seguridad
KEY_SIZE = 32  # 256 bits para AES-256 equivalente
SALT_SIZE = 16  # 128 bits de sal
NONCE_SIZE = 16  # 128 bits de nonce
HMAC_SIZE = 32  # 256 bits de HMAC

class ThreePassCrypto:
    """
    Implementa las operaciones criptográficas del protocolo Three-Pass.
    Usa XOR con la clave secreta para asegurar conmutatividad.
    """
    
    def __init__(self, secret_key: bytes = None):
        """
        Inicializa el sistema criptográfico con una clave secreta.
        
        Args:
            secret_key: Clave secreta del usuario (32 bytes). Si es None, se genera una nueva.
        """
        if secret_key is None:
            secret_key = secrets.token_bytes(KEY_SIZE)
        elif len(secret_key) != KEY_SIZE:
            raise ValueError(f"La clave debe tener exactamente {KEY_SIZE} bytes")
        
        self.secret_key = secret_key
        print(f"[THREE-PASS] Clave secreta inicializada ({len(secret_key)} bytes)")
    
    def derive_key(self, salt: bytes, context: bytes) -> bytes:
        """
        Deriva una clave usando HKDF con la clave secreta y un contexto.
        
        Args:
            salt: Sal criptográfica
            context: Información de contexto
            
        Returns:
            Clave derivada de KEY_SIZE bytes
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE,
            salt=salt,
            info=context,
            backend=default_backend()
        )
        return hkdf.derive(self.secret_key)
    
    def xor_bytes(self, data: bytes, key: bytes) -> bytes:
        """
        Realiza XOR entre dos arrays de bytes.
        Esta operación es conmutativa: XOR(XOR(M, K1), K2) = XOR(XOR(M, K2), K1)
        
        Args:
            data: Datos a cifrar/descifrar
            key: Clave para XOR
            
        Returns:
            Resultado del XOR
        """
        # Extender la clave si es necesario (usando SHA-256 en cadena)
        if len(key) < len(data):
            extended_key = key
            while len(extended_key) < len(data):
                extended_key += hashlib.sha256(extended_key).digest()
            key = extended_key[:len(data)]
        
        return bytes(a ^ b for a, b in zip(data, key))
    
    def encrypt_raw(self, plaintext: bytes) -> bytes:
        """
        Cifra datos usando XOR con la clave secreta directamente (para Three-Pass).
        
        Args:
            plaintext: Datos a cifrar
            
        Returns:
            Ciphertext
        """
        # Cifrar usando XOR con la clave secreta
        ciphertext = self.xor_bytes(plaintext, self.secret_key)
        return ciphertext
    
    def decrypt_raw(self, ciphertext: bytes) -> bytes:
        """
        Descifra datos usando XOR con la clave secreta directamente.
        
        Args:
            ciphertext: Datos cifrados
            
        Returns:
            Plaintext
        """
        # Descifrar usando XOR (misma operación que cifrado)
        plaintext = self.xor_bytes(ciphertext, self.secret_key)
        return plaintext
    
    def encrypt(self, plaintext: bytes, nonce: bytes = None) -> Dict[str, Any]:
        """
        Cifra un mensaje usando la clave secreta del usuario con HMAC.
        
        Args:
            plaintext: Mensaje en bytes a cifrar
            nonce: Nonce opcional (se genera si no se proporciona)
            
        Returns:
            Diccionario con ciphertext, nonce, salt y hmac
        """
        if nonce is None:
            nonce = secrets.token_bytes(NONCE_SIZE)
        
        # Generar sal aleatoria
        salt = secrets.token_bytes(SALT_SIZE)
        
        # Derivar clave de cifrado usando nonce como contexto
        encryption_key = self.derive_key(salt, nonce)
        
        # Cifrar usando XOR
        ciphertext = self.xor_bytes(plaintext, encryption_key)
        
        # Calcular HMAC para integridad
        h = hmac.new(self.secret_key, ciphertext + salt + nonce, hashlib.sha256)
        mac = h.digest()
        
        return {
            'ciphertext': ciphertext,
            'nonce': nonce,
            'salt': salt,
            'hmac': mac
        }
    
    def decrypt(self, encrypted_data: Dict[str, Any]) -> bytes:
        """
        Descifra un mensaje usando la clave secreta del usuario.
        
        Args:
            encrypted_data: Diccionario con ciphertext, nonce, salt y hmac
            
        Returns:
            Mensaje descifrado en bytes
            
        Raises:
            ValueError: Si el HMAC no coincide (datos manipulados)
        """
        ciphertext = encrypted_data['ciphertext']
        nonce = encrypted_data['nonce']
        salt = encrypted_data['salt']
        received_mac = encrypted_data['hmac']
        
        # Verificar HMAC
        h = hmac.new(self.secret_key, ciphertext + salt + nonce, hashlib.sha256)
        expected_mac = h.digest()
        
        if not hmac.compare_digest(expected_mac, received_mac):
            raise ValueError("HMAC inválido - datos manipulados o clave incorrecta")
        
        # Derivar clave de descifrado
        decryption_key = self.derive_key(salt, nonce)
        
        # Descifrar usando XOR (misma operación que cifrado)
        plaintext = self.xor_bytes(ciphertext, decryption_key)
        
        return plaintext


class ThreePassProtocol:
    """
    Gestor del protocolo Three-Pass completo.
    Maneja el flujo de 3 pasos y la serialización de mensajes.
    """
    
    def __init__(self, user_id: str, secret_key: bytes = None):
        """
        Inicializa el protocolo para un usuario.
        
        Args:
            user_id: Identificador único del usuario
            secret_key: Clave secreta (se genera si no se proporciona)
        """
        self.user_id = user_id
        self.crypto = ThreePassCrypto(secret_key)
        
        # Cache de mensajes en proceso (mapeo: message_id -> datos)
        self.pending_messages = {}
        
        # Contador de nonces para evitar reutilización
        self.nonce_counter = 0
        
        print(f"[THREE-PASS] Protocolo inicializado para usuario '{user_id}'")
    
    def generate_nonce(self) -> bytes:
        """
        Genera un nonce único para cada operación.
        
        Returns:
            Nonce de NONCE_SIZE bytes
        """
        self.nonce_counter += 1
        timestamp = int(time.time() * 1000000)  # Microsegundos
        
        # Combinar timestamp, contador y aleatoriedad
        nonce_data = f"{timestamp}:{self.nonce_counter}:{self.user_id}".encode('utf-8')
        nonce_data += secrets.token_bytes(8)
        
        # Derivar nonce final
        return hashlib.sha256(nonce_data).digest()[:NONCE_SIZE]
    
    def step1_sender_encrypt(self, plaintext: str, message_id: str) -> Dict[str, Any]:
        """
        PASO 1: El remitente cifra el mensaje original con su clave.
        
        Args:
            plaintext: Mensaje en texto plano
            message_id: ID único del mensaje
            
        Returns:
            Paquete cifrado para enviar al receptor (Paso 1)
        """
        print(f"[THREE-PASS] PASO 1: Remitente cifra mensaje {message_id[:8]}...")
        
        # Convertir mensaje a bytes
        plaintext_bytes = plaintext.encode('utf-8')
        
        # Cifrar con clave del remitente usando XOR directo
        ciphertext = self.crypto.encrypt_raw(plaintext_bytes)
        
        # Generar nonce y salt para autenticación
        nonce = self.generate_nonce()
        salt = secrets.token_bytes(SALT_SIZE)
        
        # Calcular HMAC para integridad
        h = hmac.new(self.crypto.secret_key, ciphertext + salt + nonce, hashlib.sha256)
        mac = h.digest()
        
        # Guardar metadatos en cache para verificación
        self.pending_messages[message_id] = {
            'step': 1,
            'nonce': nonce,
            'salt': salt,
            'hmac': mac,
            'original_length': len(plaintext_bytes),
            'timestamp': time.time()
        }
        
        # Serializar para envío
        package = {
            'step': 1,
            'message_id': message_id,
            'sender': self.user_id,
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'nonce': base64.b64encode(nonce).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
            'hmac': base64.b64encode(mac).decode('utf-8'),
            'timestamp': time.time()
        }
        
        print(f"[THREE-PASS] ✓ Paso 1 completado - Tamaño: {len(plaintext)} → {len(package['ciphertext'])} bytes")
        return package
    
    def step2_receiver_encrypt(self, step1_package: Dict[str, Any]) -> Dict[str, Any]:
        """
        PASO 2: El receptor cifra el mensaje ya cifrado con su propia clave.
        
        Args:
            step1_package: Paquete del Paso 1 recibido del remitente
            
        Returns:
            Paquete doblemente cifrado para devolver al remitente (Paso 2)
        """
        print(f"[THREE-PASS] PASO 2: Receptor cifra mensaje {step1_package['message_id'][:8]}...")
        
        # Deserializar datos del Paso 1
        step1_ciphertext = base64.b64decode(step1_package['ciphertext'])
        step1_nonce = base64.b64decode(step1_package['nonce'])
        step1_salt = base64.b64decode(step1_package['salt'])
        step1_hmac = base64.b64decode(step1_package['hmac'])
        
        # Cifrar el ciphertext del Paso 1 con clave del receptor usando XOR directo
        # Esto crea una doble capa: encrypt_B(encrypt_A(M))
        double_encrypted = self.crypto.encrypt_raw(step1_ciphertext)
        
        # Generar nonce y salt para autenticación del paso 2
        nonce2 = self.generate_nonce()
        salt2 = secrets.token_bytes(SALT_SIZE)
        
        # Guardar datos del paso 1 para Paso 4
        message_id = step1_package['message_id']
        self.pending_messages[message_id] = {
            'step': 2,
            'step1_nonce': step1_nonce,
            'step1_salt': step1_salt,
            'step1_hmac': step1_hmac,
            'timestamp': time.time()
        }
        
        # Serializar para envío de vuelta al remitente
        package = {
            'step': 2,
            'message_id': message_id,
            'receiver': self.user_id,
            'ciphertext': base64.b64encode(double_encrypted).decode('utf-8'),
            'nonce2': base64.b64encode(nonce2).decode('utf-8'),
            'salt2': base64.b64encode(salt2).decode('utf-8'),
            # También enviamos los datos originales del paso 1
            'step1_nonce': base64.b64encode(step1_nonce).decode('utf-8'),
            'step1_salt': base64.b64encode(step1_salt).decode('utf-8'),
            'step1_hmac': base64.b64encode(step1_hmac).decode('utf-8'),
            'timestamp': time.time()
        }
        
        print(f"[THREE-PASS] ✓ Paso 2 completado - Doble cifrado aplicado")
        return package
    
    def step3_sender_decrypt(self, step2_package: Dict[str, Any]) -> Dict[str, Any]:
        """
        PASO 3: El remitente quita su capa de cifrado, dejando solo la del receptor.
        
        Args:
            step2_package: Paquete del Paso 2 recibido del receptor
            
        Returns:
            Paquete con solo cifrado del receptor para envío final (Paso 3)
        """
        message_id = step2_package['message_id']
        print(f"[THREE-PASS] PASO 3: Remitente descifra su capa {message_id[:8]}...")
        
        # Verificar que tenemos los datos del Paso 1
        if message_id not in self.pending_messages:
            raise ValueError(f"No hay datos del Paso 1 para mensaje {message_id}")
        
        pending = self.pending_messages[message_id]
        if pending['step'] != 1:
            raise ValueError(f"Estado inválido: esperaba paso 1, tengo paso {pending['step']}")
        
        # Deserializar datos del Paso 2
        double_encrypted = base64.b64decode(step2_package['ciphertext'])
        
        # Descifrar para quitar la capa del remitente usando XOR directo
        # En XOR: decrypt_A(encrypt_B(encrypt_A(M))) = encrypt_B(M)
        # Porque: (M ⊕ K_A) ⊕ K_B ⊕ K_A = M ⊕ K_B
        single_encrypted = self.crypto.decrypt_raw(double_encrypted)
        
        # Serializar para envío final al receptor
        package = {
            'step': 3,
            'message_id': message_id,
            'sender': self.user_id,
            'ciphertext': base64.b64encode(single_encrypted).decode('utf-8'),
            # Reenviar los metadatos originales del paso 1 para verificación
            'step1_nonce': step2_package['step1_nonce'],
            'step1_salt': step2_package['step1_salt'],
            'step1_hmac': step2_package['step1_hmac'],
            'timestamp': time.time()
        }
        
        # Limpiar cache
        del self.pending_messages[message_id]
        
        print(f"[THREE-PASS] ✓ Paso 3 completado - Capa del remitente removida")
        return package
    
    def step4_receiver_decrypt(self, step3_package: Dict[str, Any]) -> str:
        """
        PASO 4 (FINAL): El receptor descifra el mensaje final.
        
        Args:
            step3_package: Paquete del Paso 3 recibido del remitente
            
        Returns:
            Mensaje en texto plano
        """
        message_id = step3_package['message_id']
        print(f"[THREE-PASS] PASO 4: Receptor descifra mensaje final {message_id[:8]}...")
        
        # Verificar que tenemos los datos del Paso 2
        if message_id not in self.pending_messages:
            raise ValueError(f"No hay datos del Paso 2 para mensaje {message_id}")
        
        pending = self.pending_messages[message_id]
        if pending['step'] != 2:
            raise ValueError(f"Estado inválido: esperaba paso 2, tengo paso {pending['step']}")
        
        # El paquete del Paso 3 contiene encrypt_B(M)
        step3_ciphertext = base64.b64decode(step3_package['ciphertext'])
        
        # Descifrar con clave del receptor usando XOR directo
        # decrypt_B(encrypt_B(M)) = M
        # Porque: M ⊕ K_B ⊕ K_B = M
        plaintext_bytes = self.crypto.decrypt_raw(step3_ciphertext)
        
        # Convertir a string
        plaintext = plaintext_bytes.decode('utf-8')
        
        # Limpiar cache
        del self.pending_messages[message_id]
        
        print(f"[THREE-PASS] ✓ Paso 4 completado - Mensaje descifrado: '{plaintext[:50]}...'")
        return plaintext


class KeyManager:
    """
    Gestor de claves para usuarios del sistema.
    Almacena y recupera claves de forma segura.
    """
    
    def __init__(self, storage_path: str = None):
        """
        Inicializa el gestor de claves.
        
        Args:
            storage_path: Ruta donde almacenar las claves (opcional)
        """
        self.storage_path = storage_path
        self.keys = {}  # Cache en memoria: {user_id: secret_key}
        print(f"[KEY-MANAGER] Inicializado (storage: {storage_path or 'memoria'})")
    
    def generate_key(self, user_id: str) -> bytes:
        """
        Genera una nueva clave secreta para un usuario.
        
        Args:
            user_id: Identificador del usuario
            
        Returns:
            Clave secreta de KEY_SIZE bytes
        """
        # Usar HKDF para derivar clave desde fuente de alta entropía
        master_secret = secrets.token_bytes(KEY_SIZE)
        user_context = user_id.encode('utf-8')
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE,
            salt=secrets.token_bytes(SALT_SIZE),
            info=b'three-pass-protocol-key:' + user_context,
            backend=default_backend()
        )
        
        secret_key = hkdf.derive(master_secret)
        
        # Almacenar en cache
        self.keys[user_id] = secret_key
        
        # Calcular fingerprint para logging
        fingerprint = hashlib.sha256(secret_key).hexdigest()[:16]
        print(f"[KEY-MANAGER] Clave generada para '{user_id}' (fingerprint: {fingerprint})")
        
        return secret_key
    
    def get_key(self, user_id: str) -> bytes:
        """
        Obtiene la clave de un usuario (genera una nueva si no existe).
        
        Args:
            user_id: Identificador del usuario
            
        Returns:
            Clave secreta del usuario
        """
        if user_id not in self.keys:
            return self.generate_key(user_id)
        return self.keys[user_id]
    
    def export_key_hex(self, user_id: str) -> str:
        """
        Exporta la clave de un usuario en formato hexadecimal.
        
        Args:
            user_id: Identificador del usuario
            
        Returns:
            Clave en formato hexadecimal
        """
        key = self.get_key(user_id)
        return key.hex()
    
    def import_key_hex(self, user_id: str, key_hex: str):
        """
        Importa una clave desde formato hexadecimal.
        
        Args:
            user_id: Identificador del usuario
            key_hex: Clave en formato hexadecimal
        """
        key = bytes.fromhex(key_hex)
        if len(key) != KEY_SIZE:
            raise ValueError(f"Clave inválida: debe tener {KEY_SIZE} bytes")
        
        self.keys[user_id] = key
        fingerprint = hashlib.sha256(key).hexdigest()[:16]
        print(f"[KEY-MANAGER] Clave importada para '{user_id}' (fingerprint: {fingerprint})")
    
    def delete_key(self, user_id: str):
        """
        Elimina la clave de un usuario.
        
        Args:
            user_id: Identificador del usuario
        """
        if user_id in self.keys:
            del self.keys[user_id]
            print(f"[KEY-MANAGER] Clave eliminada para '{user_id}'")


# Instancia global del gestor de claves
key_manager = KeyManager()


def create_protocol_for_user(user_id: str, secret_key: bytes = None) -> ThreePassProtocol:
    """
    Crea una instancia del protocolo para un usuario.
    
    Args:
        user_id: Identificador del usuario
        secret_key: Clave secreta (opcional, se genera si no se proporciona)
        
    Returns:
        Instancia de ThreePassProtocol configurada
    """
    if secret_key is None:
        secret_key = key_manager.get_key(user_id)
    
    return ThreePassProtocol(user_id, secret_key)


# Funciones de utilidad para la aplicación

def serialize_package(package: Dict[str, Any]) -> str:
    """
    Serializa un paquete a JSON para envío por red.
    
    Args:
        package: Paquete del protocolo
        
    Returns:
        String JSON
    """
    return json.dumps(package, ensure_ascii=False)


def deserialize_package(package_json: str) -> Dict[str, Any]:
    """
    Deserializa un paquete desde JSON.
    
    Args:
        package_json: String JSON del paquete
        
    Returns:
        Diccionario del paquete
    """
    return json.loads(package_json)


# ==============================================================================
# FUNCIONES DE SEGURIDAD
# ==============================================================================

def verify_package_integrity(package: Dict[str, Any]) -> bool:
    """
    Verifica la integridad de un paquete (campos requeridos, tipos, etc.).
    
    Args:
        package: Paquete a verificar
        
    Returns:
        True si el paquete es válido
    """
    required_fields = ['step', 'message_id', 'timestamp']
    
    for field in required_fields:
        if field not in package:
            print(f"[SECURITY] ⚠️ Campo requerido faltante: {field}")
            return False
    
    # Verificar que step es válido
    if package['step'] not in [1, 2, 3]:
        print(f"[SECURITY] ⚠️ Paso inválido: {package['step']}")
        return False
    
    # Verificar timestamp (no muy antiguo ni futuro)
    current_time = time.time()
    msg_time = package['timestamp']
    
    # Permitir hasta 5 minutos de diferencia
    if abs(current_time - msg_time) > 300:
        print(f"[SECURITY] ⚠️ Timestamp fuera de rango: {abs(current_time - msg_time):.0f}s")
        return False
    
    return True


def detect_replay_attack(message_id: str, seen_messages: set) -> bool:
    """
    Detecta intentos de replay attack.
    
    Args:
        message_id: ID del mensaje
        seen_messages: Set de IDs de mensajes ya procesados
        
    Returns:
        True si es un ataque de replay
    """
    if message_id in seen_messages:
        print(f"[SECURITY] 🚨 REPLAY ATTACK detectado: {message_id}")
        return True
    
    seen_messages.add(message_id)
    return False


# ==============================================================================
# LOGGING Y DEBUG
# ==============================================================================

def print_protocol_stats(protocol: ThreePassProtocol):
    """
    Imprime estadísticas del protocolo.
    
    Args:
        protocol: Instancia del protocolo
    """
    print("\n" + "="*70)
    print(f"[THREE-PASS] Estadísticas para '{protocol.user_id}'")
    print("="*70)
    print(f"Usuario: {protocol.user_id}")
    print(f"Mensajes pendientes: {len(protocol.pending_messages)}")
    print(f"Nonces generados: {protocol.nonce_counter}")
    
    if protocol.pending_messages:
        print("\nMensajes en proceso:")
        for msg_id, data in protocol.pending_messages.items():
            print(f"  - {msg_id[:12]}... (Paso {data['step']})")
    
    print("="*70 + "\n")


# ==============================================================================
# INICIALIZACIÓN
# ==============================================================================

print("[THREE-PASS] ✓ Módulo three_pass_protocol.py cargado")
print(f"[THREE-PASS] Configuración: KEY={KEY_SIZE*8}bits, SALT={SALT_SIZE*8}bits, NONCE={NONCE_SIZE*8}bits")
