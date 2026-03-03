import re

# Leer el archivo original
with open(r'C:\Users\edgar\Desktop\Chat_P2P_Seguro v7.0\templates\chat.html.backup_antes_fix', 'r', encoding='utf-8') as f:
    content = f.read()

# FIX 1: displayMessage() - Cambiar la lógica para que NO borre mensajes reales
old_display_message = """    function displayMessage(sender, message, timestamp = null, messageId = null, isRead = false) {
        const list = document.getElementById('message-list');
        
        const placeholder = list.querySelector('.text-center');
        if (placeholder && placeholder.parentElement === list) {
            list.innerHTML = '';
        }"""

new_display_message = """    function displayMessage(sender, message, timestamp = null, messageId = null, isRead = false) {
        const list = document.getElementById('message-list');
        
        // FIX BUG 1: Solo limpiar si NO hay mensajes reales (solo placeholder vacío)
        const hasMessages = list.querySelector('.message-bubble');
        if (!hasMessages) {
            list.innerHTML = '';
        }"""

content = content.replace(old_display_message, new_display_message)
print("✅ FIX 1 aplicado: displayMessage()")

# FIX 2: displaySystemMessage() - Mismo cambio
old_display_system = """    function displaySystemMessage(message, type = 'info') {
        const list = document.getElementById('message-list');
        
        const placeholder = list.querySelector('.text-center');
        if (placeholder && placeholder.parentElement === list) {
            list.innerHTML = '';
        }"""

new_display_system = """    function displaySystemMessage(message, type = 'info') {
        const list = document.getElementById('message-list');
        
        // FIX BUG 2: Solo limpiar si NO hay mensajes reales (solo placeholder vacío)
        const hasMessages = list.querySelector('.message-bubble');
        if (!hasMessages) {
            list.innerHTML = '';
        }"""

content = content.replace(old_display_system, new_display_system)
print("✅ FIX 2 aplicado: displaySystemMessage()")

# FIX 3: Comentar selectPeer() innecesario en update_peers
old_update_peers = """        updatePeerList();
        
        if (selectedRecipient) {
            selectPeer(selectedRecipient);
        }
    });"""

new_update_peers = """        updatePeerList();
        
        // FIX BUG 3: Comentado - innecesario y causa re-renderizado
        // if (selectedRecipient) {
        //     selectPeer(selectedRecipient);
        // }
    });"""

content = content.replace(old_update_peers, new_update_peers)
print("✅ FIX 3 aplicado: update_peers handler")

# Guardar el archivo corregido
with open(r'C:\Users\edgar\Desktop\Chat_P2P_Seguro v7.0\templates\chat.html', 'w', encoding='utf-8') as f:
    f.write(content)

print("\n🎉 ¡ARCHIVO CORREGIDO!")
print("📁 Guardado en: C:\\Users\\edgar\\Desktop\\Chat_P2P_Seguro v7.0\\templates\\chat.html")
print("\n✅ Los 3 bugs han sido arreglados:")
print("   1. displayMessage() ya NO borra mensajes existentes")
print("   2. displaySystemMessage() ya NO borra mensajes existentes") 
print("   3. update_peers ya NO re-renderiza innecesariamente")
