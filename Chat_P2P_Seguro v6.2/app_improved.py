import json
import socket
import threading
import time
import signal
import sys
import secrets
import logging
import uuid
import os
import hashlib
from datetime import datetime
from flask import Flask, render_template, request, session, redirect, url_for, flash, jsonify
from flask_socketio import SocketIO, emit
from OpenSSL import crypto

# Three-Pass Protocol
from three_pass_protocol import (
    ThreePassProtocol, 
    key_manager, 
    create_protocol_for_user,
    serialize_package,
    deserialize_package,
    verify_package_integrity,
    detect_replay_attack,
    print_protocol_stats
)

# Configurar logging detallado
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger(__name__)

# Intentar importar netifaces
try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False
    logger.warning("⚠️ 'netifaces' no está instalado. Instala con: pip install netifaces")

# ----------------------------------------------------------------------
# 1. CONFIGURACIÓN INICIAL
# ----------------------------------------------------------------------

app = Flask(__name__, static_folder='static', static_url_path='/static')
app.secret_key = secrets.token_hex(32)  # Clave más larga para mejor seguridad
WEB_PORT = 13000
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Diccionario mejorado para almacenar peers conectados
CONNECTED_PEERS = {}
CONNECTED_PEERS_LOCK = threading.Lock()

# Almacenamiento de grupos
GROUPS = {}
GROUPS_LOCK = threading.Lock()

# Almacenamiento de estado de lectura de mensajes
MESSAGE_STATUS = {}
MESSAGE_STATUS_LOCK = threading.Lock()

# Set para rastrear nombres de usuario activos
ACTIVE_USERNAMES = set()
USERNAMES_LOCK = threading.Lock()

# Mapeos
PEER_ID_TO_USERNAME = {}
PEER_ID_LOCK = threading.Lock()

SID_TO_USERNAME = {}
SID_LOCK = threading.Lock()

# Configuraciones del P2P Discovery (UDP)
UDP_PORT = 50000
MULTICAST_GROUP = '255.255.255.255'
DISCOVERY_INTERVAL = 5

# Variable global para el descubridor activo
discoverer = None
discoverer_lock = threading.Lock()

# Estadísticas del sistema
SYSTEM_STATS = {
    'start_time': time.time(),
    'messages_sent': 0,
    'messages_received': 0,
    'connections': 0,
    'disconnections': 0,
    'errors': 0,
    'groups_created': 0
}
STATS_LOCK = threading.Lock()

# Three-Pass Protocol - Gestión de protocolos por usuario
USER_PROTOCOLS = {}  # {username: ThreePassProtocol}
PROTOCOLS_LOCK = threading.Lock()

# Protección contra replay attacks
SEEN_MESSAGE_IDS = set()
SEEN_MESSAGES_LOCK = threading.Lock()

# ----------------------------------------------------------------------
# 2. GENERACIÓN DE CERTIFICADOS SSL AUTO-REGENERADOS
# ----------------------------------------------------------------------

def generate_self_signed_cert():
    """Genera certificados SSL autofirmados que se regeneran en cada inicio."""
    cert_dir = os.path.join(os.path.dirname(__file__), 'ssl_certs')
    os.makedirs(cert_dir, exist_ok=True)
    
    cert_file = os.path.join(cert_dir, 'cert.pem')
    key_file = os.path.join(cert_dir, 'key.pem')
    
    # Eliminar certificados anteriores
    for f in [cert_file, key_file]:
        if os.path.exists(f):
            os.remove(f)
            print(f"[SSL] 🗑️ Eliminado certificado anterior: {os.path.basename(f)}")
    
    # Crear nuevo par de llaves RSA
    k = crypto.PKey()
    k.generate_key(crypto.TYPE_RSA, 4096)  # 4096 bits para mayor seguridad
    
    # Crear certificado
    cert = crypto.X509()
    cert.get_subject().C = "ES"
    cert.get_subject().ST = "Catalunya"
    cert.get_subject().L = "Barcelona"
    cert.get_subject().O = "Guardianes H.E."
    cert.get_subject().OU = "Security Operations"
    cert.get_subject().CN = "localhost"
    
    # Serial number aleatorio
    cert.set_serial_number(secrets.randbits(128))
    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(365*24*60*60)  # Válido por 1 año
    cert.set_issuer(cert.get_subject())
    cert.set_pubkey(k)
    cert.sign(k, 'sha256')
    
    # Escribir archivos
    with open(cert_file, 'wb') as f:
        f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
    with open(key_file, 'wb') as f:
        f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, k))
    
    # Calcular fingerprint
    cert_der = crypto.dump_certificate(crypto.FILETYPE_ASN1, cert)
    fingerprint = hashlib.sha256(cert_der).hexdigest()
    
    logger.info(f"🔐 Certificados SSL regenerados")
    print(f"[SSL] ✅ Nuevos certificados SSL generados")
    print(f"[SSL]    📜 Certificado: {cert_file}")
    print(f"[SSL]    🔑 Llave privada: {key_file}")
    print(f"[SSL]    🔖 SHA256 Fingerprint: {fingerprint[:32]}...")
    
    return cert_file, key_file

# ----------------------------------------------------------------------
# 3. UTILIDADES DE RED - MEJORADAS
# ----------------------------------------------------------------------

def get_local_ip_and_broadcast():
    """Obtiene la IP local y la IP de broadcast de manera robusta."""
    
    # Método 1: Usar netifaces (más confiable)
    if NETIFACES_AVAILABLE:
        try:
            gws = netifaces.gateways()
            if 'default' in gws and netifaces.AF_INET in gws['default']:
                iface = gws['default'][netifaces.AF_INET][1]
                addrs = netifaces.ifaddresses(iface)
                
                if netifaces.AF_INET in addrs:
                    ip_info = addrs[netifaces.AF_INET][0]
                    local_ip = ip_info['addr']
                    
                    broadcast_ip = ip_info.get('broadcast')
                    if not broadcast_ip:
                        netmask = ip_info.get('netmask', '255.255.255.0')
                        ip_parts = list(map(int, local_ip.split('.')))
                        mask_parts = list(map(int, netmask.split('.')))
                        broadcast_parts = [(ip_parts[i] | (~mask_parts[i] & 0xFF)) for i in range(4)]
                        broadcast_ip = '.'.join(map(str, broadcast_parts))
                    
                    if not local_ip.startswith('169.254.'):
                        logger.info(f"✓ IP detectada con netifaces: {local_ip}")
                        return local_ip, broadcast_ip
        except Exception as e:
            logger.error(f"❌ netifaces falló: {e}")
    
    # Método 2: Conectar a servidor externo
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        if not local_ip.startswith('169.254.') and not local_ip.startswith('127.'):
            broadcast_ip = '.'.join(local_ip.split('.')[:3] + ['255'])
            logger.info(f"✓ IP detectada con socket: {local_ip}")
            return local_ip, broadcast_ip
    except Exception as e:
        logger.error(f"❌ Método de socket falló: {e}")
    
    # Método 3: Fallback hostname
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        
        if not local_ip.startswith('169.254.') and not local_ip.startswith('127.'):
            broadcast_ip = '.'.join(local_ip.split('.')[:3] + ['255'])
            logger.warning(f"⚠️ IP detectada con hostname: {local_ip}")
            return local_ip, broadcast_ip
    except Exception:
        pass
    
    logger.critical("❌ No se pudo detectar una IP válida. Verifica tu conexión de red.")
    return '127.0.0.1', '255.255.255.255'

def is_valid_ip(ip):
    """Valida que una IP no sea local ni APIPA"""
    if ip.startswith('127.') or ip.startswith('169.254.'):
        logger.warning(f"⚠️ IP inválida detectada: {ip}")
        return False
    return True

# ----------------------------------------------------------------------
# 4. P2P DISCOVERY THREAD (UDP) - MEJORADO Y ROBUSTO
# ----------------------------------------------------------------------

class P2PDiscoverer(threading.Thread):
    """Hilo para enviar y recibir mensajes de descubrimiento P2P por UDP Broadcast."""
    
    def __init__(self, username, local_ip, broadcast_ip, udp_port, web_port):
        super().__init__()
        self.username = username
        self.local_ip = local_ip
        self.broadcast_ip = broadcast_ip
        self.udp_port = udp_port
        self.web_port = web_port
        self.stop_event = threading.Event()
        self.discovered_peers = {}
        self.peer_timestamps = {}
        self.peers_lock = threading.Lock()
        self.daemon = True
        
        print(f"[P2P DISCOVERY] Iniciando descubridor...")
        print(f"[P2P DISCOVERY]    Usuario: {self.username}")
        print(f"[P2P DISCOVERY]    IP Local: {self.local_ip}")
        print(f"[P2P DISCOVERY]    Broadcast: {self.broadcast_ip}")
        print(f"[P2P DISCOVERY]    Puerto UDP: {self.udp_port}")
        logger.info(f"🔍 Descubridor P2P iniciado para {self.username}")

    def run(self):
        """Bucle principal del hilo de descubrimiento."""
        send_sock = None
        listen_sock = None
        
        try:
            send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            send_sock.settimeout(0.1)

            listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            if hasattr(socket, 'SO_REUSEPORT'):
                try:
                    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except (AttributeError, OSError):
                    pass
            
            bind_success = False
            for attempt in range(5):
                try:
                    listen_sock.bind(('0.0.0.0', self.udp_port))
                    listen_sock.settimeout(0.1)
                    bind_success = True
                    print(f"[P2P DISCOVERY] ✅ Socket UDP vinculado en puerto {self.udp_port}")
                    logger.info(f"✓ Socket UDP vinculado en puerto {self.udp_port}")
                    break
                except OSError as e:
                    error_msg = str(e)
                    if "Address already in use" in error_msg or "Only one usage" in error_msg:
                        if attempt < 4:
                            print(f"[P2P DISCOVERY] ⚠️ Puerto {self.udp_port} ocupado, reintentando ({attempt + 1}/5)...")
                            logger.warning(f"⚠️ Puerto {self.udp_port} ocupado, reintentando ({attempt + 1}/5)...")
                            time.sleep(1)
                        else:
                            print(f"[P2P DISCOVERY] ❌ FATAL: Puerto UDP {self.udp_port} ocupado después de 5 intentos")
                            logger.critical(f"❌ FATAL: Puerto UDP {self.udp_port} ocupado después de 5 intentos")
                            with STATS_LOCK:
                                SYSTEM_STATS['errors'] += 1
                            return
                    else:
                        print(f"[P2P DISCOVERY] ❌ Error inesperado al vincular socket: {e}")
                        logger.error(f"❌ Error inesperado al vincular socket: {e}")
                        with STATS_LOCK:
                            SYSTEM_STATS['errors'] += 1
                        return
            
            if not bind_success:
                return
            
            discovery_data = json.dumps({
                'type': 'discovery',
                'username': self.username,
                'ip': self.local_ip,
                'web_port': self.web_port,
                'timestamp': time.time()
            }).encode('utf-8')
            
            last_broadcast_time = 0
            last_stats_time = time.time()
            
            print(f"[P2P DISCOVERY] 🎯 Descubridor activo y escuchando...")
            logger.info(f"🎯 Descubridor activo y escuchando...")
            
            while not self.stop_event.is_set():
                current_time = time.time()
                
                if current_time - last_broadcast_time > DISCOVERY_INTERVAL:
                    try:
                        send_sock.sendto(discovery_data, (self.broadcast_ip, self.udp_port))
                        last_broadcast_time = current_time
                    except Exception as e:
                        print(f"[P2P BROADCAST] ❌ Error enviando broadcast: {e}")
                        logger.error(f"❌ Error enviando broadcast: {e}")
                        with STATS_LOCK:
                            SYSTEM_STATS['errors'] += 1

                try:
                    data, addr = listen_sock.recvfrom(1024)
                    peer_ip = addr[0]

                    try:
                        peer_data = json.loads(data.decode('utf-8'))
                        
                        if peer_data.get('type') == 'discovery':
                            peer_username = peer_data.get('username')
                            peer_ip_reported = peer_data.get('ip', peer_ip)
                            peer_port = peer_data.get('web_port', WEB_PORT)
                            
                            if peer_username == self.username:
                                continue
                            
                            if not is_valid_ip(peer_ip_reported):
                                continue
                            
                            if peer_username:
                                with self.peers_lock:
                                    peer_info = {
                                        'ip': peer_ip_reported,
                                        'port': peer_port,
                                        'last_seen': current_time
                                    }
                                    
                                    is_new = peer_username not in self.discovered_peers
                                    
                                    self.discovered_peers[peer_username] = peer_info
                                    self.peer_timestamps[peer_username] = current_time
                                    
                                    if is_new:
                                        print(f"[P2P DISCOVERY] 🔵 NUEVO PEER UDP: {peer_username} ({peer_ip_reported}:{peer_port})")
                                        logger.info(f"🔵 NUEVO PEER UDP: {peer_username} ({peer_ip_reported}:{peer_port})")
                                    
                                    with app.app_context():
                                        broadcast_peers_update()
                    
                    except json.JSONDecodeError:
                        logger.debug(f"⚠️ Paquete UDP inválido recibido de {peer_ip}")
                    except Exception as e:
                        print(f"[P2P DISCOVERY] ❌ Error procesando paquete UDP: {e}")
                        logger.error(f"❌ Error procesando paquete UDP: {e}")
                        with STATS_LOCK:
                            SYSTEM_STATS['errors'] += 1

                except socket.timeout:
                    pass
                except Exception as e:
                    if not self.stop_event.is_set():
                        print(f"[P2P DISCOVERY] ❌ Error en recepción UDP: {e}")
                        logger.error(f"❌ Error en recepción UDP: {e}")
                        with STATS_LOCK:
                            SYSTEM_STATS['errors'] += 1
                    
                with self.peers_lock:
                    inactive_peers = [
                        user for user, timestamp in self.peer_timestamps.items()
                        if current_time - timestamp > (DISCOVERY_INTERVAL * 3)
                    ]
                    
                    for user in inactive_peers:
                        peer_info = self.discovered_peers.get(user, {})
                        print(f"[P2P DISCOVERY] 🔴 PEER INACTIVO: {user} ({peer_info.get('ip', 'N/A')})")
                        logger.info(f"🔴 PEER INACTIVO: {user} ({peer_info.get('ip', 'N/A')})")
                        del self.discovered_peers[user]
                        del self.peer_timestamps[user]
                        
                        with app.app_context():
                            broadcast_peers_update()
                
                if current_time - last_stats_time > 30:
                    with self.peers_lock:
                        active_peers = len(self.discovered_peers)
                    
                    with CONNECTED_PEERS_LOCK:
                        socketio_peers = len(CONNECTED_PEERS)
                    
                    logger.info(f"📊 STATS: {active_peers} peers UDP | {socketio_peers} peers WebSocket")
                    last_stats_time = current_time
                    
                time.sleep(0.01)
        
        except Exception as e:
            print(f"[P2P DISCOVERY] ❌ FATAL: Error en hilo descubridor: {e}")
            logger.critical(f"❌ FATAL: Error en hilo descubridor: {e}")
            with STATS_LOCK:
                SYSTEM_STATS['errors'] += 1
        
        finally:
            if send_sock:
                try:
                    send_sock.close()
                except:
                    pass
            
            if listen_sock:
                try:
                    listen_sock.close()
                except:
                    pass
            
            print("[P2P DISCOVERY] 🛑 Hilo de descubrimiento terminado")
            logger.info("🛑 Hilo de descubrimiento terminado")

    def stop(self):
        """Detiene el hilo de descubrimiento."""
        print("[P2P DISCOVERY] 🛑 Deteniendo descubridor P2P...")
        logger.info("🛑 Deteniendo descubridor P2P...")
        self.stop_event.set()

    def get_peers(self):
        """Devuelve una copia de los peers descubiertos."""
        with self.peers_lock:
            return self.discovered_peers.copy()

# ----------------------------------------------------------------------
# 5. FUNCIONES DE GRUPOS
# ----------------------------------------------------------------------

def create_group(group_name, creator, members):
    """Crea un nuevo grupo con los miembros especificados."""
    with GROUPS_LOCK:
        group_id = str(uuid.uuid4())
        GROUPS[group_id] = {
            'name': group_name,
            'creator': creator,
            'members': members,
            'created_at': time.time()
        }
        
        with STATS_LOCK:
            SYSTEM_STATS['groups_created'] += 1
        
        print(f"[GROUPS] 📁 Nuevo grupo creado: '{group_name}' por {creator}")
        print(f"[GROUPS]    - ID: {group_id}")
        print(f"[GROUPS]    - Miembros: {', '.join(members)}")
        logger.info(f"📁 Grupo creado: {group_name} ({len(members)} miembros)")
        
        return group_id

def get_user_groups(username):
    """Obtiene todos los grupos en los que participa un usuario."""
    with GROUPS_LOCK:
        user_groups = {}
        for group_id, group_data in GROUPS.items():
            if username in group_data['members'] or username == group_data['creator']:
                user_groups[group_id] = group_data.copy()
        return user_groups

def delete_group(group_id, requester):
    """Elimina un grupo (solo el creador puede hacerlo)."""
    with GROUPS_LOCK:
        if group_id in GROUPS:
            group = GROUPS[group_id]
            if requester == group['creator']:
                del GROUPS[group_id]
                print(f"[GROUPS] 🗑️ Grupo eliminado: '{group['name']}' por {requester}")
                logger.info(f"🗑️ Grupo eliminado: {group['name']}")
                return True
            else:
                print(f"[GROUPS] ❌ Usuario {requester} no autorizado para eliminar grupo")
                return False
        return False

# ----------------------------------------------------------------------
# 6. SISTEMA DE CONFIRMACIÓN DE LECTURA
# ----------------------------------------------------------------------

def register_message(message_id, sender, recipient):
    """Registra un mensaje enviado para tracking de lectura."""
    with MESSAGE_STATUS_LOCK:
        MESSAGE_STATUS[message_id] = {
            'sender': sender,
            'recipient': recipient,
            'read': False,
            'sent_at': time.time(),
            'read_at': None
        }
        print(f"[MSG_STATUS] 📨 Mensaje registrado: {message_id} ({sender} → {recipient})")

def mark_message_read(message_id):
    """Marca un mensaje como leído."""
    with MESSAGE_STATUS_LOCK:
        if message_id in MESSAGE_STATUS:
            MESSAGE_STATUS[message_id]['read'] = True
            MESSAGE_STATUS[message_id]['read_at'] = time.time()
            print(f"[MSG_STATUS] ✅ Mensaje marcado como leído: {message_id}")
            return True
        return False

def get_message_status(message_id):
    """Obtiene el estado de lectura de un mensaje."""
    with MESSAGE_STATUS_LOCK:
        return MESSAGE_STATUS.get(message_id, {})

# ----------------------------------------------------------------------
# 7. THREE-PASS PROTOCOL - FUNCIONES AUXILIARES
# ----------------------------------------------------------------------

def initialize_user_protocol(username: str) -> ThreePassProtocol:
    """
    Inicializa el protocolo Three-Pass para un usuario.
    Genera una clave secreta única si no existe.
    
    Args:
        username: Nombre del usuario
        
    Returns:
        Instancia de ThreePassProtocol
    """
    with PROTOCOLS_LOCK:
        if username not in USER_PROTOCOLS:
            # Generar clave secreta para el usuario
            secret_key = key_manager.generate_key(username)
            
            # Crear instancia del protocolo
            protocol = ThreePassProtocol(username, secret_key)
            USER_PROTOCOLS[username] = protocol
            
            logger.info(f"🔐 Three-Pass Protocol inicializado para {username}")
            print(f"[THREE-PASS] ✅ Protocolo creado para '{username}'")
            
            return protocol
        else:
            return USER_PROTOCOLS[username]

def get_user_protocol(username: str) -> ThreePassProtocol:
    """
    Obtiene el protocolo de un usuario (lo crea si no existe).
    
    Args:
        username: Nombre del usuario
        
    Returns:
        Instancia de ThreePassProtocol
    """
    with PROTOCOLS_LOCK:
        if username not in USER_PROTOCOLS:
            return initialize_user_protocol(username)
        return USER_PROTOCOLS[username]

def cleanup_user_protocol(username: str):
    """
    Limpia el protocolo de un usuario al hacer logout.
    
    Args:
        username: Nombre del usuario
    """
    with PROTOCOLS_LOCK:
        if username in USER_PROTOCOLS:
            protocol = USER_PROTOCOLS[username]
            
            # Mostrar estadísticas finales
            if protocol.pending_messages:
                logger.warning(f"⚠️ Usuario {username} tenía {len(protocol.pending_messages)} mensajes pendientes")
            
            # Eliminar protocolo
            del USER_PROTOCOLS[username]
            
            # Eliminar clave del usuario
            key_manager.delete_key(username)
            
            logger.info(f"🧹 Protocolo Three-Pass limpiado para {username}")
            print(f"[THREE-PASS] 🗑️ Protocolo eliminado para '{username}'")

def cleanup_old_seen_messages():
    """
    Limpia mensajes vistos antiguos para evitar crecimiento infinito del set.
    Se ejecuta periódicamente.
    """
    # En una implementación real, usar un diccionario con timestamps
    # Por ahora, si el set crece mucho, lo vaciamos
    with SEEN_MESSAGES_LOCK:
        if len(SEEN_MESSAGE_IDS) > 10000:
            logger.warning("⚠️ Limpiando cache de mensajes vistos (>10000 entradas)")
            SEEN_MESSAGE_IDS.clear()

# ----------------------------------------------------------------------
# 8. SOCKETIO Y RUTAS WEB - MEJORADAS
# ----------------------------------------------------------------------

def broadcast_peers_update():
    """Emite la lista actualizada de peers."""
    try:
        with CONNECTED_PEERS_LOCK:
            socketio_connected = list(CONNECTED_PEERS.keys())
        
        udp_peers = {}
        if discoverer:
            udp_peers = discoverer.get_peers()
        
        all_peers = {}
        
        with CONNECTED_PEERS_LOCK:
            for username, info in CONNECTED_PEERS.items():
                try:
                    all_peers[username] = {
                        'peer_id': str(info.get('peer_id', '')),
                        'ip': str(info['ip']),
                        'port': int(info.get('port', WEB_PORT)),
                        'status': 'online',
                        'connection_type': 'websocket',
                        'connected_at': float(info.get('connected_at', time.time()))
                    }
                except (ValueError, TypeError, KeyError) as e:
                    logger.error(f"❌ Error serializando peer {username}: {e}")
                    continue
        
        for username, info in udp_peers.items():
            try:
                if username in all_peers:
                    all_peers[username]['connection_type'] = 'both'
                else:
                    all_peers[username] = {
                        'peer_id': str(info.get('peer_id', '')),
                        'ip': str(info['ip']),
                        'port': int(info['port']),
                        'status': 'discovered',
                        'connection_type': 'udp',
                        'connected_at': float(info.get('last_seen', time.time()))
                    }
            except (ValueError, TypeError, KeyError) as e:
                logger.error(f"❌ Error serializando peer UDP {username}: {e}")
                continue
        
        data = {
            'peers': all_peers,
            'socketio_connected': socketio_connected,
            'udp_peers': {k: str(v['ip']) for k, v in udp_peers.items() if 'ip' in v},
            'all_peers': sorted(list(all_peers.keys())),
            'total_count': len(all_peers),
            'timestamp': time.time()
        }
        
        socketio.emit('update_peers', data)
        logger.info(f"📡 Update_peers emitido: {len(all_peers)} peers activos")
    
    except Exception as e:
        logger.error(f"❌ Error crítico emitiendo update_peers: {e}")
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@app.route('/', methods=['GET', 'POST'])
def index():
    """Página de inicio de sesión."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        
        print(f"[LOGIN] Intento de login con username: '{username}'")
        
        if not username:
            error_msg = 'El nombre de usuario no puede estar vacío'
            flash(error_msg, 'error')
            return render_template('login.html', error=error_msg)
        
        if len(username) < 3:
            error_msg = 'El nombre debe tener al menos 3 caracteres'
            flash(error_msg, 'error')
            return render_template('login.html', error=error_msg)
        
        if len(username) > 20:
            error_msg = 'El nombre no puede tener más de 20 caracteres'
            flash(error_msg, 'error')
            return render_template('login.html', error=error_msg)
        
        with USERNAMES_LOCK:
            if username in ACTIVE_USERNAMES:
                error_msg = f'❌ El nombre "{username}" ya está en uso. Elige otro nombre.'
                logger.warning(f"⚠️ LOGIN DUPLICADO RECHAZADO: {username}")
                flash(error_msg, 'error')
                return render_template('login.html', error=error_msg)
            
            peer_id = str(uuid.uuid4())
            ACTIVE_USERNAMES.add(username)
            
            with PEER_ID_LOCK:
                PEER_ID_TO_USERNAME[peer_id] = username
        
        session['username'] = username
        session['peer_id'] = peer_id
        
        local_ip, _ = get_local_ip_and_broadcast()
        
        # Inicializar protocolo Three-Pass para el usuario
        protocol = initialize_user_protocol(username)
        print(f"[LOGIN] 🔐 Protocolo Three-Pass activo para {username}")
        
        logger.info(f"✅ LOGIN EXITOSO: {username} (ID: {peer_id[:8]}...) desde {local_ip}")
        
        with STATS_LOCK:
            SYSTEM_STATS['connections'] += 1
        
        return redirect(url_for('chat'))
    
    return render_template('login.html')

@app.route('/chat')
def chat():
    """Página del chat."""
    if 'username' not in session:
        return redirect(url_for('index'))
    
    username = session.get('username')
    local_ip, _ = get_local_ip_and_broadcast()
    
    # Obtener grupos del usuario
    user_groups = get_user_groups(username)
    
    return render_template('chat.html', 
                         username=username, 
                         local_ip=local_ip,
                         web_port=WEB_PORT,
                         groups=user_groups)

@app.route('/logout')
def logout():
    """Cierra la sesión del usuario y limpia todos los registros."""
    username = session.get('username', 'Anónimo')
    peer_id = session.get('peer_id', 'N/A')
    
    with USERNAMES_LOCK:
        ACTIVE_USERNAMES.discard(username)
    
    with PEER_ID_LOCK:
        if peer_id in PEER_ID_TO_USERNAME:
            del PEER_ID_TO_USERNAME[peer_id]
    
    with CONNECTED_PEERS_LOCK:
        if username in CONNECTED_PEERS:
            del CONNECTED_PEERS[username]
    
    sid = session.get('sid')
    if sid:
        with SID_LOCK:
            if sid in SID_TO_USERNAME:
                del SID_TO_USERNAME[sid]
    
    # Limpiar protocolo Three-Pass del usuario
    cleanup_user_protocol(username)
    
    logger.info(f"👋 LOGOUT: {username} (ID: {peer_id})")
    
    session.clear()
    
    with STATS_LOCK:
        SYSTEM_STATS['disconnections'] += 1
    
    broadcast_peers_update()
    
    return redirect(url_for('index'))

# Handlers de SocketIO

@socketio.on('connect')
def handle_connect(auth=None):
    """Maneja la conexión de un nuevo cliente."""
    global discoverer
    
    username = session.get('username')
    peer_id = session.get('peer_id')
    sid = request.sid
    
    if not username or not peer_id:
        logger.error(f"❌ Conexión rechazada - sin credenciales (SID: {sid})")
        emit('redirect', {'url': url_for('index')}, room=sid)
        return
    
    local_ip, broadcast_ip = get_local_ip_and_broadcast()
    
    try:
        with CONNECTED_PEERS_LOCK:
            CONNECTED_PEERS[username] = {
                'peer_id': peer_id,
                'ip': local_ip,
                'port': WEB_PORT,
                'sid': sid,
                'connected_at': time.time()
            }
        
        with SID_LOCK:
            SID_TO_USERNAME[sid] = username
        
        logger.info(f"🟢 WEBSOCKET CONECTADO: {username} (ID: {peer_id[:8]}...) desde {local_ip}")
        
        with CONNECTED_PEERS_LOCK:
            current_peers = {}
            for user, info in CONNECTED_PEERS.items():
                if user != username:
                    try:
                        current_peers[user] = {
                            'peer_id': str(info.get('peer_id', '')),
                            'ip': str(info['ip']),
                            'port': int(info.get('port', WEB_PORT)),
                            'status': 'online',
                            'connection_type': 'websocket',
                            'connected_at': float(info.get('connected_at', time.time()))
                        }
                    except Exception as e:
                        continue
        
        emit('initial_peers', {
            'peers': current_peers,
            'count': len(current_peers),
            'message': f'Hay {len(current_peers)} peers activos en la red'
        }, room=sid)
        
        new_peer_data = {
            'username': username,
            'peer_id': peer_id,
            'ip': local_ip,
            'port': WEB_PORT,
            'status': 'online',
            'connection_type': 'websocket',
            'connected_at': time.time()
        }
        
        socketio.emit('new_peer_joined', new_peer_data, skip_sid=sid)
        
        with discoverer_lock:
            if discoverer and discoverer.is_alive():
                if discoverer.username == username and discoverer.broadcast_ip == broadcast_ip:
                    logger.info(f"♻️ Reutilizando descubridor para {username}")
                else:
                    discoverer.stop()
                    discoverer.join(timeout=2)
                    time.sleep(0.5)
            
            global MULTICAST_GROUP
            MULTICAST_GROUP = broadcast_ip
            
            for attempt in range(3):
                try:
                    discoverer = P2PDiscoverer(username, local_ip, broadcast_ip, UDP_PORT, WEB_PORT)
                    discoverer.start()
                    logger.info(f"✅ Descubridor P2P activo para {username}")
                    break
                except OSError as e:
                    if attempt < 2:
                        time.sleep(2)
                    else:
                        raise
        
        time.sleep(0.1)
        broadcast_peers_update()
        
        emit('system_message', {
            'message': f'¡Bienvenido {username}! Conectado exitosamente.',
            'type': 'success'
        }, room=sid)
    
    except Exception as e:
        logger.error(f"❌ ERROR CRÍTICO en conexión de {username}: {e}")
        emit('system_message', {
            'message': f'Error al conectar: {str(e)}. Por favor recarga la página.',
            'type': 'error'
        }, room=sid)
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@socketio.on('disconnect')
def handle_disconnect():
    """Maneja la desconexión de un cliente."""
    sid = request.sid
    username_to_remove = None
    peer_id_to_remove = None
    
    with SID_LOCK:
        username_to_remove = SID_TO_USERNAME.get(sid)
    
    if not username_to_remove:
        with CONNECTED_PEERS_LOCK:
            for user, data in list(CONNECTED_PEERS.items()):
                if data['sid'] == sid:
                    username_to_remove = user
                    peer_id_to_remove = data.get('peer_id', 'N/A')
                    del CONNECTED_PEERS[user]
                    break
    else:
        with CONNECTED_PEERS_LOCK:
            if username_to_remove in CONNECTED_PEERS:
                peer_id_to_remove = CONNECTED_PEERS[username_to_remove].get('peer_id', 'N/A')
                del CONNECTED_PEERS[username_to_remove]
    
    with SID_LOCK:
        if sid in SID_TO_USERNAME:
            del SID_TO_USERNAME[sid]
    
    if username_to_remove:
        with USERNAMES_LOCK:
            ACTIVE_USERNAMES.discard(username_to_remove)
        
        if peer_id_to_remove and peer_id_to_remove != 'N/A':
            with PEER_ID_LOCK:
                if peer_id_to_remove in PEER_ID_TO_USERNAME:
                    del PEER_ID_TO_USERNAME[peer_id_to_remove]

    if username_to_remove:
        logger.info(f"🔴 WEBSOCKET DESCONECTADO: {username_to_remove} (ID: {peer_id_to_remove})")
        
        socketio.emit('peer_disconnected', {
            'username': username_to_remove,
            'peer_id': peer_id_to_remove,
            'timestamp': time.time()
        })
        
        broadcast_peers_update()
        
        with STATS_LOCK:
            SYSTEM_STATS['disconnections'] += 1

@socketio.on('send_p2p_message')
def handle_p2p_message(data):
    """Maneja el envío de mensajes usando Three-Pass Protocol."""
    sender = session.get('username')
    recipient = data.get('recipient')
    plaintext = data.get('encrypted_content')  # Es el mensaje en texto plano del cliente
    message_id = data.get('message_id', str(uuid.uuid4()))
    
    if not sender or not recipient or not plaintext:
        emit('system_message', {
            'message': 'Datos de mensaje inválidos.',
            'type': 'error'
        })
        return
    
    try:
        # Obtener protocolo del remitente
        sender_protocol = get_user_protocol(sender)
        
        # PASO 1: El remitente cifra el mensaje
        step1_package = sender_protocol.step1_sender_encrypt(plaintext, message_id)
        
        print(f"[THREE-PASS] PASO 1: {sender} → {recipient} (ID: {message_id[:8]}...)")
        logger.info(f"🔐 THREE-PASS PASO 1: {sender} → {recipient}")
        
        # Verificar que el receptor está conectado
        with CONNECTED_PEERS_LOCK:
            if recipient not in CONNECTED_PEERS:
                emit('system_message', {
                    'message': f"El destinatario '{recipient}' no está conectado.",
                    'type': 'warning'
                })
                return
            
            recipient_sid = CONNECTED_PEERS[recipient]['sid']
        
        # Enviar paquete del PASO 1 al receptor
        socketio.emit('three_pass_step1', step1_package, room=recipient_sid)
        
        # Notificar al remitente que el proceso inició
        emit('three_pass_initiated', {
            'message_id': message_id,
            'recipient': recipient,
            'step': 1
        })
        
        with STATS_LOCK:
            SYSTEM_STATS['messages_sent'] += 1
    
    except Exception as e:
        logger.error(f"❌ Error en Three-Pass PASO 1: {e}")
        emit('system_message', {
            'message': f'Error al iniciar cifrado: {str(e)}',
            'type': 'error'
        })
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@socketio.on('three_pass_step1')
def handle_three_pass_step1(data):
    """Maneja el PASO 1 del protocolo Three-Pass (receptor recibe mensaje cifrado)."""
    receiver = session.get('username')
    
    if not receiver:
        return
    
    try:
        # Verificar integridad del paquete
        if not verify_package_integrity(data):
            logger.error(f"❌ PASO 1: Paquete inválido de {data.get('sender', 'unknown')}")
            return
        
        message_id = data['message_id']
        sender = data['sender']
        
        # Verificar replay attack
        with SEEN_MESSAGES_LOCK:
            if detect_replay_attack(message_id, SEEN_MESSAGE_IDS):
                logger.error(f"🚨 REPLAY ATTACK detectado: {message_id}")
                return
        
        print(f"[THREE-PASS] PASO 1 recibido: {sender} → {receiver} (ID: {message_id[:8]}...)")
        
        # Obtener protocolo del receptor
        receiver_protocol = get_user_protocol(receiver)
        
        # PASO 2: El receptor cifra el mensaje ya cifrado
        step2_package = receiver_protocol.step2_receiver_encrypt(data)
        
        print(f"[THREE-PASS] PASO 2: {receiver} → {sender} (ID: {message_id[:8]}...)")
        logger.info(f"🔐 THREE-PASS PASO 2: {receiver} → {sender}")
        
        # Enviar paquete del PASO 2 de vuelta al remitente
        with CONNECTED_PEERS_LOCK:
            if sender in CONNECTED_PEERS:
                sender_sid = CONNECTED_PEERS[sender]['sid']
                socketio.emit('three_pass_step2', step2_package, room=sender_sid)
            else:
                logger.warning(f"⚠️ Remitente {sender} desconectado durante PASO 2")
    
    except Exception as e:
        logger.error(f"❌ Error en Three-Pass PASO 2: {e}")
        emit('system_message', {
            'message': f'Error en cifrado: {str(e)}',
            'type': 'error'
        })
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@socketio.on('three_pass_step2')
def handle_three_pass_step2(data):
    """Maneja el PASO 2 del protocolo Three-Pass (remitente recibe mensaje doblemente cifrado)."""
    sender = session.get('username')
    
    if not sender:
        return
    
    try:
        # Verificar integridad del paquete
        if not verify_package_integrity(data):
            logger.error(f"❌ PASO 2: Paquete inválido")
            return
        
        message_id = data['message_id']
        receiver = data['receiver']
        
        print(f"[THREE-PASS] PASO 2 recibido: {receiver} → {sender} (ID: {message_id[:8]}...)")
        
        # Obtener protocolo del remitente
        sender_protocol = get_user_protocol(sender)
        
        # PASO 3: El remitente quita su capa de cifrado
        step3_package = sender_protocol.step3_sender_decrypt(data)
        
        print(f"[THREE-PASS] PASO 3: {sender} → {receiver} (ID: {message_id[:8]}...)")
        logger.info(f"🔐 THREE-PASS PASO 3: {sender} → {receiver}")
        
        # Enviar paquete del PASO 3 al receptor
        with CONNECTED_PEERS_LOCK:
            if receiver in CONNECTED_PEERS:
                receiver_sid = CONNECTED_PEERS[receiver]['sid']
                socketio.emit('three_pass_step3', step3_package, room=receiver_sid)
            else:
                logger.warning(f"⚠️ Receptor {receiver} desconectado durante PASO 3")
    
    except Exception as e:
        logger.error(f"❌ Error en Three-Pass PASO 3: {e}")
        emit('system_message', {
            'message': f'Error en descifrado: {str(e)}',
            'type': 'error'
        })
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@socketio.on('three_pass_step3')
def handle_three_pass_step3(data):
    """Maneja el PASO 3 del protocolo Three-Pass (receptor descifra mensaje final)."""
    receiver = session.get('username')
    
    if not receiver:
        return
    
    try:
        # Verificar integridad del paquete
        if not verify_package_integrity(data):
            logger.error(f"❌ PASO 3: Paquete inválido")
            return
        
        message_id = data['message_id']
        sender = data['sender']
        
        print(f"[THREE-PASS] PASO 3 recibido: {sender} → {receiver} (ID: {message_id[:8]}...)")
        
        # Obtener protocolo del receptor
        receiver_protocol = get_user_protocol(receiver)
        
        # PASO 4 (FINAL): El receptor descifra el mensaje
        plaintext = receiver_protocol.step4_receiver_decrypt(data)
        
        print(f"[THREE-PASS] ✅ PASO 4 completado: Mensaje descifrado")
        logger.info(f"✅ THREE-PASS COMPLETO: {sender} → {receiver}")
        
        # Registrar mensaje para tracking de lectura
        register_message(message_id, sender, receiver)
        
        # Enviar mensaje descifrado al receptor
        emit('p2p_message', {
            'sender': sender,
            'encrypted_content': plaintext,  # Ya descifrado
            'message_id': message_id,
            'timestamp': time.time(),
            'three_pass': True  # Indicar que usó Three-Pass
        })
        
        with STATS_LOCK:
            SYSTEM_STATS['messages_received'] += 1
        
        # Notificar al remitente que el mensaje fue entregado
        with CONNECTED_PEERS_LOCK:
            if sender in CONNECTED_PEERS:
                sender_sid = CONNECTED_PEERS[sender]['sid']
                socketio.emit('three_pass_delivered', {
                    'message_id': message_id,
                    'recipient': receiver,
                    'timestamp': time.time()
                }, room=sender_sid)
    
    except Exception as e:
        logger.error(f"❌ Error en Three-Pass PASO 4: {e}")
        emit('system_message', {
            'message': f'Error al descifrar mensaje: {str(e)}',
            'type': 'error'
        })
        with STATS_LOCK:
            SYSTEM_STATS['errors'] += 1

@socketio.on('message_read_confirmation')
def handle_message_read(data):
    """Maneja las confirmaciones de lectura de mensajes."""
    message_id = data.get('message_id')
    reader = session.get('username')
    
    if message_id and mark_message_read(message_id):
        # Obtener el sender original
        msg_status = get_message_status(message_id)
        sender = msg_status.get('sender')
        
        if sender:
            with CONNECTED_PEERS_LOCK:
                if sender in CONNECTED_PEERS:
                    sender_sid = CONNECTED_PEERS[sender]['sid']
                    
                    socketio.emit('message_read_status', {
                        'message_id': message_id,
                        'read_by': reader,
                        'read_at': time.time()
                    }, room=sender_sid)
                    
                    logger.info(f"✅ Confirmación de lectura: {message_id[:8]}... leído por {reader}")

@socketio.on('create_group')
def handle_create_group(data):
    """Maneja la creación de grupos."""
    creator = session.get('username')
    group_name = data.get('group_name', '').strip()
    members = data.get('members', [])
    
    if not group_name:
        emit('system_message', {
            'message': 'El nombre del grupo no puede estar vacío.',
            'type': 'error'
        })
        return
    
    if not members:
        emit('system_message', {
            'message': 'Debes seleccionar al menos un miembro.',
            'type': 'error'
        })
        return
    
    # Agregar al creador si no está en la lista
    if creator not in members:
        members.append(creator)
    
    group_id = create_group(group_name, creator, members)
    
    # Notificar al creador
    emit('group_created', {
        'group_id': group_id,
        'group_name': group_name,
        'members': members,
        'creator': creator,
        'created_at': time.time()
    })
    
    # Notificar a todos los miembros
    with CONNECTED_PEERS_LOCK:
        for member in members:
            if member != creator and member in CONNECTED_PEERS:
                member_sid = CONNECTED_PEERS[member]['sid']
                socketio.emit('group_invitation', {
                    'group_id': group_id,
                    'group_name': group_name,
                    'creator': creator,
                    'members': members
                }, room=member_sid)

@socketio.on('send_group_message')
def handle_group_message(data):
    """Maneja el envío de mensajes a grupos."""
    sender = session.get('username')
    group_id = data.get('group_id')
    encrypted_content = data.get('encrypted_content')
    message_id = data.get('message_id', str(uuid.uuid4()))
    
    if not sender or not group_id or not encrypted_content:
        emit('system_message', {
            'message': 'Datos de mensaje grupal inválidos.',
            'type': 'error'
        })
        return
    
    with GROUPS_LOCK:
        if group_id not in GROUPS:
            emit('system_message', {
                'message': 'El grupo no existe.',
                'type': 'error'
            })
            return
        
        group = GROUPS[group_id]
        members = group['members']
        
        if sender not in members and sender != group['creator']:
            emit('system_message', {
                'message': 'No eres miembro de este grupo.',
                'type': 'error'
            })
            return
    
    # Enviar mensaje a todos los miembros excepto el sender
    with CONNECTED_PEERS_LOCK:
        for member in members:
            if member != sender and member in CONNECTED_PEERS:
                member_sid = CONNECTED_PEERS[member]['sid']
                socketio.emit('group_message', {
                    'group_id': group_id,
                    'group_name': group['name'],
                    'sender': sender,
                    'encrypted_content': encrypted_content,
                    'message_id': message_id,
                    'timestamp': time.time()
                }, room=member_sid)
    
    logger.info(f"📢 Mensaje grupal de {sender} en grupo {group['name']} (ID: {message_id[:8]}...)")
    
    with STATS_LOCK:
        SYSTEM_STATS['messages_sent'] += len(members) - 1

@socketio.on('request_peers_update')
def handle_request_peers_update():
    """Maneja solicitudes manuales de actualización de peers."""
    username = session.get('username', 'Anónimo')
    broadcast_peers_update()

# ----------------------------------------------------------------------
# 8. LIMPIEZA Y ARRANQUE
# ----------------------------------------------------------------------

def print_ascii_logo():
    """Imprime el logo ASCII del proyecto."""
    cyan = '\033[96m'
    blue = '\033[94m'
    green = '\033[92m'
    reset = '\033[0m'
    bold = '\033[1m'
    
    logo = f"""
{cyan}{bold}
 ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ ██╗ █████╗ ███╗   ██╗███████╗███████╗
██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗██║██╔══██╗████╗  ██║██╔════╝██╔════╝
██║  ███╗██║   ██║███████║██████╔╝██║  ██║██║███████║██╔██╗ ██║█████╗  ███████╗
██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║██║██╔══██║██║╚██╗██║██╔══╝  ╚════██║
╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝██║██║  ██║██║ ╚████║███████╗███████║
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
{reset}
{blue}██╗  ██╗    ███████╗    
██║  ██║    ██╔════╝    
███████║    █████╗      {green}H A C K E R   E D I T I O N{blue}
██╔══██║    ██╔══╝      
██║  ██║ ██╗███████╗ ██╗
╚═╝  ╚═╝ ╚═╝╚══════╝ ╚═╝{reset}

{cyan}═══════════════════════════════════════════════════════════════════════════════{reset}
{bold}{green}                      CHAT P2P SEGURO v6.0 - SECURE TERMINAL{reset}
{cyan}═══════════════════════════════════════════════════════════════════════════════{reset}
"""
    print(logo)

def stop_server(signum, frame):
    """Maneja Ctrl+C para detener el servidor limpiamente."""
    global discoverer
    
    print("\n[SHUTDOWN] ═══════════════════════════════════════════")
    print("[SHUTDOWN] 🛑 Señal de detención recibida...")
    logger.info("\n🛑 Deteniendo servidor...")
    
    uptime = time.time() - SYSTEM_STATS['start_time']
    print(f"[SHUTDOWN] 📊 ESTADÍSTICAS FINALES:")
    print(f"[SHUTDOWN]    - Tiempo activo: {uptime:.0f}s")
    print(f"[SHUTDOWN]    - Conexiones: {SYSTEM_STATS['connections']}")
    print(f"[SHUTDOWN]    - Desconexiones: {SYSTEM_STATS['disconnections']}")
    print(f"[SHUTDOWN]    - Mensajes enviados: {SYSTEM_STATS['messages_sent']}")
    print(f"[SHUTDOWN]    - Grupos creados: {SYSTEM_STATS['groups_created']}")
    print(f"[SHUTDOWN]    - Errores: {SYSTEM_STATS['errors']}")
    
    if discoverer:
        print("[SHUTDOWN] 🛑 Deteniendo descubridor P2P...")
        discoverer.stop()
        discoverer.join(timeout=2)
    
    print("[SHUTDOWN] ✅ Servidor detenido correctamente")
    print("[SHUTDOWN] ═══════════════════════════════════════════\n")
    sys.exit(0)

if __name__ == '__main__':
    signal.signal(signal.SIGINT, stop_server)
    
    # Imprimir logo ASCII
    print_ascii_logo()
    
    print("[NUEVAS FUNCIONALIDADES v6.0 + THREE-PASS PROTOCOL]")
    print("           ✅ HTTPS con certificados auto-regenerados")
    print("           ✅ Sistema de grupos personalizables")
    print("           ✅ Confirmaciones de lectura con ticks verdes")
    print("           ✅ Interfaz estilo hacking profesional")
    print("           ✅ Hashes ocultos en transmisión")
    print("           🔐 THREE-PASS PROTOCOL (Shamir) - SIN INTERCAMBIO DE CLAVES")
    print("           🔐 Cifrado conmutativo con HKDF-SHA256")
    print("           🔐 Protección contra MITM y Replay Attacks")
    print("="*79)
    
    # Generar certificados SSL
    cert_file, key_file = generate_self_signed_cert()
    
    local_ip_start, broadcast_ip_start = get_local_ip_and_broadcast()
    MULTICAST_GROUP = broadcast_ip_start
    
    print(f"🌐 URL Web (HTTPS):  https://127.0.0.1:{WEB_PORT}/")
    print(f"                     https://{local_ip_start}:{WEB_PORT}/")
    print(f"📍 IP Local:         {local_ip_start}")
    print(f"📡 Broadcast:        {broadcast_ip_start}")
    print(f"🔊 Puerto UDP:       {UDP_PORT}")
    print(f"🔐 Puerto Web:       {WEB_PORT}")
    print("="*70 + "\n")
    
    logger.info("🚀 Iniciando servidor HTTPS con nuevas funcionalidades...")
    
    try:
        # Iniciar con SSL usando ssl_context
        import ssl
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(cert_file, key_file)
        
        socketio.run(
            app, 
            host='0.0.0.0', 
            port=WEB_PORT, 
            debug=False, 
            use_reloader=False,
            ssl_context=ssl_context
        )
    except Exception as e:
        print(f"[INICIO] ❌ FATAL: Error al iniciar servidor HTTPS: {e}")
        logger.critical(f"❌ FATAL: Error al iniciar servidor HTTPS: {e}")
        print("[INICIO] 💡 Intentando iniciar sin SSL...")
        
        try:
            socketio.run(app, host='0.0.0.0', port=WEB_PORT, debug=False, use_reloader=False)
        except Exception as e2:
            print(f"[INICIO] ❌ FATAL: Error al iniciar servidor HTTP: {e2}")
            logger.critical(f"❌ FATAL: Error al iniciar servidor: {e2}")
