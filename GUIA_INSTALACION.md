# NAVAJA SUIZA DEL NETWORKING - Guía de Instalación y Uso

## 📋 REQUISITOS PREVIOS

### Windows 10/11
- Python 3.8 o superior
- Privilegios de administrador (para algunas funciones)

## 🚀 INSTALACIÓN

### Paso 1: Instalar Python
1. Descargar Python desde: https://www.python.org/downloads/
2. Durante la instalación, marcar "Add Python to PATH"
3. Verificar instalación:
   ```cmd
   python --version
   ```

### Paso 2: Instalar Dependencias

Opción A - INSTALACIÓN COMPLETA (Recomendada):
```cmd
pip install requests dnspython python-whois psutil netifaces
pip install pysnmp
```

Opción B - INSTALACIÓN MÍNIMA (Funciones básicas):
```cmd
pip install requests
```

### Paso 3: Ejecutar la Aplicación
```cmd
python network_tools.py
```

## 🧰 COMPILAR CON PYINSTALLER

```cmd
pip install pyinstaller
build.bat
```

Opcional (exe único):
```cmd
build.bat onefile
```

## 🎯 FUNCIONALIDADES

### 🌐 ESCÁNER DE RED
- **Funcionalidad:** Escanea toda una red para encontrar dispositivos activos
- **Uso:**
  1. Ingresa el rango de red (ej: 192.168.1.0/24)
  2. Selecciona opciones (resolver nombres, detectar SO)
  3. Click en "ESCANEAR"
- **Salida:** Lista de IPs activas con nombres de host y SO detectado

### 🔍 ESCANEO DE PUERTOS
- **Funcionalidad:** Escanea puertos TCP de un host específico
- **Uso:**
  1. Ingresa el host objetivo (IP o dominio)
  2. Selecciona tipo de escaneo o define puertos personalizados
  3. Click en "ESCANEAR PUERTOS"
- **Presets disponibles:**
  - Puertos Comunes (Top 100)
  - Servicios Web (80, 443, 8080...)
  - Servicios de Correo (25, 110, 143...)
  - Bases de Datos (MySQL, PostgreSQL, MongoDB...)
  - Acceso Remoto (SSH, RDP, VNC)
  - Rango Personalizado

### 📶 PING & TRACEROUTE
- **Ping:** Prueba de conectividad básica
  - Configurar cantidad de paquetes
  - Modo continuo disponible
- **Traceroute:** Traza la ruta de red hasta el destino
  - Muestra todos los saltos intermedios
  - Útil para diagnosticar problemas de enrutamiento

### 📡 DNS LOOKUP
- **Funcionalidad:** Consultas DNS de registros
- **Tipos soportados:**
  - A (IPv4)
  - AAAA (IPv6)
  - MX (Servidores de correo)
  - NS (Servidores de nombres)
  - TXT (Registros de texto)
  - CNAME (Alias)
  - SOA (Start of Authority)
  - PTR (DNS Reverso)
- **DNS Reverso:** Obtiene el nombre de dominio desde una IP

### 🔢 CALCULADORA DE SUBREDES
- **Funcionalidad:** Calcula toda la información de una subred
- **Información proporcionada:**
  - Dirección de red y broadcast
  - Rango de hosts usables
  - Máscara de subred y wildcard
  - Representación binaria
  - Clase de red
  - Tipo (privada/pública)

### 📝 WHOIS
- **Funcionalidad:** Consulta información de registro de dominios
- **Información obtenida:**
  - Registrador
  - Fechas de creación/expiración
  - Name servers
  - Estado del dominio
  - Información de contacto (si disponible)

### 🔧 UTILIDADES
- **Información de IP:**
  - Geolocalización (país, ciudad, coordenadas)
  - ISP y ASN
  - Zona horaria
  - Detección de VPN/Proxy
  
- **Mi IP Pública:**
  - Obtiene tu IP pública actual
  - Muestra información completa automáticamente
  
- **Conversor de IP:**
  - Convierte entre formatos:
    - Decimal punteada (192.168.1.1)
    - Decimal 32-bit (3232235777)
    - Binario
    - Hexadecimal
    - Octal
    
- **MAC Lookup:**
  - Identifica fabricante por dirección MAC
  - Muestra OUI y tipo de dirección

## 💾 EXPORTACIÓN DE RESULTADOS

Todas las pestañas incluyen botón "EXPORTAR" para guardar resultados en:
- Archivo de texto (.txt)
- CSV (.csv)
- JSON (.json)

## ⚠️ CONSIDERACIONES DE SEGURIDAD

### Uso Empresarial
Esta herramienta está diseñada para uso en redes empresariales donde tienes autorización explícita.

### IMPORTANTE:
- ✅ Usar SOLO en redes propias o con autorización
- ✅ Ideal para diagnóstico y auditorías autorizadas
- ❌ NO usar en redes de terceros sin permiso
- ❌ El escaneo no autorizado es ILEGAL

### Mejores Prácticas:
1. Documenta tus escaneos
2. Informa al equipo de IT antes de escanear
3. Escanea fuera de horas pico si es posible
4. Guarda logs de todas las actividades

## 🔧 SOLUCIÓN DE PROBLEMAS

### Error: "Módulo no instalado"
**Solución:**
```cmd
pip install [nombre_del_modulo]
```

### Error: "Acceso denegado"
**Solución:**
- Ejecutar CMD como Administrador
- Click derecho en CMD > "Ejecutar como administrador"
- Ejecutar: `python network_tools.py`

### Firewall bloqueando escaneos
**Solución:**
1. Agregar excepción en Windows Defender Firewall
2. Configuración > Firewall > Permitir app
3. Agregar Python.exe

### Ping/Traceroute no funciona
**Solución:**
- Verificar que ICMP esté habilitado en el firewall
- Algunos routers/hosts bloquean ICMP por defecto

### DNS Lookup falla
**Solución:**
```cmd
pip install dnspython
```

### WHOIS no responde
**Solución:**
```cmd
pip install python-whois
```

## 📊 EJEMPLOS DE USO EMPRESARIAL

### Caso 1: Auditoría de Red
```
1. Escáner de Red: Descubrir todos los dispositivos
2. Por cada IP encontrada:
   - Escaneo de Puertos: Identificar servicios
   - DNS Lookup: Verificar registros
3. Exportar resultados para documentación
```

### Caso 2: Diagnóstico de Conectividad
```
1. Ping: Verificar si el host responde
2. Traceroute: Identificar dónde falla la conexión
3. DNS Lookup: Verificar resolución de nombres
```

## 🚀 FUNCIONES PRO (NUEVAS)

- 🖥️ Postura local del equipo (IP, gateway, DNS, rutas, ARP, proxy, NIC)
- 🌐 Traceroute avanzado (Pathping/MTR, Path MTU, TCP traceroute)
- 📡 DNS profesional (comparador de resolvers + SPF/DMARC/DKIM/SRV)
- 🔐 TLS / Cert Checker
- 🧱 Reachability Matrix (ICMP/TCP/DNS/HTTP/SMB/RDP)
- 📟 SNMP Quick Check (sysDescr, sysName, uptime, interfaces)
- 🧭 L2 Discovery (LLDP/CDP + MAC/ARP por SNMP)
- ⚡ Performance LAN (iperf3)
- 🧾 Evidence Pack (JSON/TXT/CSV/log + ZIP opcional)
- 🗂️ Perfiles corporativos de puertos
- 👤 Modo operador + Ticket
- 🧠 Diagnóstico guiado (wizard)

## 🔧 DEPENDENCIAS OPCIONALES

- `pysnmp` para SNMP / LLDP / CDP
- `iperf3` instalado en el sistema para Performance LAN
- `tracetcp` (Windows) para TCP traceroute
- `mtr` (Linux) para MTR continuo

### Caso 3: Mapeo de Infraestructura
```
1. Calculadora de Subredes: Planificar segmentación
2. Escáner de Red: Mapear dispositivos
3. MAC Lookup: Identificar fabricantes de equipos
```

### Caso 4: Análisis de Seguridad
```
1. Escaneo de Puertos: Identificar servicios expuestos
2. WHOIS: Verificar propiedad de dominios
3. IP Info: Geolocalizar conexiones sospechosas
```

## 🎨 ATAJOS DE TECLADO

- `Ctrl+A` - Seleccionar todo en área de texto
- `Ctrl+C` - Copiar texto seleccionado
- `Ctrl+F` - Buscar en resultados (en widget de texto)

## 📈 CARACTERÍSTICAS AVANZADAS

### Escaneo Rápido vs. Completo
- **Rápido:** Timeout de 1 segundo por host
- **Completo:** Incluye resolución DNS y detección de SO

### Optimización de Rendimiento
- Escaneos multihilo para mayor velocidad
- Timeouts configurables
- Opción de detener escaneos en progreso

### Formatos de Salida
- Texto plano para documentación
- CSV para análisis en Excel
- JSON para integración con otras herramientas

## 🆘 SOPORTE

### Problemas Comunes

**P: ¿Por qué algunos hosts no responden al ping?**
R: Muchos hosts/firewalls bloquean ICMP. Prueba escaneo de puertos.

**P: ¿El escaneo es detectado por sistemas de seguridad?**
R: Sí, los IDS/IPS pueden detectar escaneos. Usa solo en redes autorizadas.

**P: ¿Cómo acelerar los escaneos?**
R: Reduce el rango de red o usa presets de puertos más pequeños.

**P: ¿Funciona en redes WiFi?**
R: Sí, funciona en cualquier interfaz de red.

## 🔄 ACTUALIZACIONES

Para actualizar las dependencias:
```cmd
pip install --upgrade requests dnspython python-whois psutil netifaces
```

## 📝 NOTAS FINALES

- Esta herramienta es para propósitos educativos y de diagnóstico
- Úsala responsablemente y dentro de la ley
- Mantén Python y las dependencias actualizadas
- Reporta bugs o sugerencias al equipo de IT

## 🏢 USO EN PRODUCCIÓN

Para uso empresarial continuo:
1. Crear acceso directo en el escritorio
2. Documentar procedimientos de uso
3. Capacitar al equipo técnico
4. Establecer políticas de uso
5. Mantener logs de actividades

---

**Versión:** 1.0
**Última actualización:** 2024
**Compatibilidad:** Windows 10/11, Python 3.8+
