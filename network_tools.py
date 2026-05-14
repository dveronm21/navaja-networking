"""
NETWORK TOOLS - Herramientas Profesionales de Red
Aplicación con interfaz gráfica para análisis y diagnóstico de redes
Autor: Sistema de Análisis de Redes
Versión: 1.0
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import threading
import socket
import subprocess
import platform
import re
import struct
import json
import csv
import os
import ssl
import zipfile
import getpass
import shutil
import sys
import asyncio
from datetime import datetime
import ipaddress
import base64
import hashlib
import urllib.parse
import html
import time

# Importaciones opcionales con manejo de errores
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    import netifaces
    HAS_NETIFACES = True
except ImportError:
    HAS_NETIFACES = False

try:
    from tcp_latency import measure_latency
    HAS_TCP_LATENCY = True
    TCP_LATENCY_IMPORT_ERROR = None
except Exception as e:
    HAS_TCP_LATENCY = False
    TCP_LATENCY_IMPORT_ERROR = str(e)

try:
    import ping3
    HAS_PING3 = True
    PING3_IMPORT_ERROR = None
except Exception as e:
    HAS_PING3 = False
    PING3_IMPORT_ERROR = str(e)

try:
    from scapy.all import ARP, Ether, srp, conf as scapy_conf
    HAS_SCAPY = True
    SCAPY_IMPORT_ERROR = None
except Exception as e:
    HAS_SCAPY = False
    SCAPY_IMPORT_ERROR = str(e)

try:
    import nmap
    HAS_NMAP = True
    NMAP_IMPORT_ERROR = None
except Exception as e:
    HAS_NMAP = False
    NMAP_IMPORT_ERROR = str(e)

PYSNMP_API = None
try:
    from pysnmp.hlapi import (
        SnmpEngine,
        CommunityData,
        UdpTransportTarget,
        ContextData,
        ObjectType,
        ObjectIdentity,
        getCmd,
        nextCmd,
    )
    HAS_PYSNMP = True
    PYSNMP_API = "sync"
    PYSNMP_IMPORT_ERROR = None
except Exception as e:
    try:
        from pysnmp.hlapi.asyncio import (
            SnmpEngine,
            CommunityData,
            UdpTransportTarget,
            ContextData,
            ObjectType,
            ObjectIdentity,
            get_cmd,
            next_cmd,
            walk_cmd,
        )
        HAS_PYSNMP = True
        PYSNMP_API = "async"
        PYSNMP_IMPORT_ERROR = None
    except Exception as e2:
        HAS_PYSNMP = False
        PYSNMP_IMPORT_ERROR = str(e2 or e)


class TwoRowNotebook(tk.Frame):
    """Notebook simple con dos filas de pestañas"""
    def __init__(self, master, bg="#0f0c29", fg="#00ff00", accent="#00ffff", **kwargs):
        super().__init__(master, bg=bg, **kwargs)
        self._bg = bg
        self._fg = fg
        self._accent = accent
        self._tabs = []
        self._selected = None

        self._tab_bar = tk.Frame(self, bg=bg)
        self._tab_bar.pack(fill='x', padx=10, pady=(0, 5))

        self._row1 = tk.Frame(self._tab_bar, bg=bg)
        self._row1.pack(fill='x')
        self._row2 = tk.Frame(self._tab_bar, bg=bg)
        self._row2.pack(fill='x', pady=(2, 0))

        self.content = tk.Frame(self, bg=bg)
        self.content.pack(fill='both', expand=True)

    def add(self, tab, text=""):
        self._tabs.append({"frame": tab, "text": text, "button": None})
        self._rebuild_tabs()
        if self._selected is None:
            self.select(0)

    def select(self, index):
        if index < 0 or index >= len(self._tabs):
            return
        if self._selected is not None:
            self._tabs[self._selected]["frame"].pack_forget()
        self._selected = index
        frame = self._tabs[index]["frame"]
        frame.pack(fill='both', expand=True)
        self._update_tab_styles()

    def _rebuild_tabs(self):
        for t in self._tabs:
            if t["button"] is not None:
                t["button"].destroy()
                t["button"] = None

        count = len(self._tabs)
        split = (count + 1) // 2

        for idx, t in enumerate(self._tabs):
            parent = self._row1 if idx < split else self._row2
            btn = tk.Button(parent,
                            text=t["text"],
                            bg="#1a1a2e",
                            fg=self._fg,
                            activebackground="#2a2a3e",
                            activeforeground=self._accent,
                            font=("Courier New", 9, "bold"),
                            bd=2,
                            relief="raised",
                            cursor="hand2")
            btn.config(command=lambda i=idx: self.select(i))
            btn.pack(side="left", padx=3, pady=2)
            t["button"] = btn

        self._update_tab_styles()

    def _update_tab_styles(self):
        for idx, t in enumerate(self._tabs):
            btn = t.get("button")
            if not btn:
                continue
            if idx == self._selected:
                btn.config(bg="#2a2a3e", fg=self._accent, relief="sunken")
            else:
                btn.config(bg="#1a1a2e", fg=self._fg, relief="raised")


class NetworkToolsApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Tools - v1.0")
        self.root.geometry("1200x800")
        self.root.configure(bg='#0f0c29')
        
        # Configurar estilo
        self.setup_styles()
        
        # Variables
        self.stop_scan = False
        self.stop_pro_scan_flag = False
        self.log_entries = []
        self.output_widgets = {}
        self.last_matrix_results = []
        self.last_local_posture = ""
        self.last_wizard_results = ""
        self.app_version = "1.1-pro"
        self.scan_throttle = 0.003
        self.last_qos_stats = {"latency_ms": None, "jitter_ms": None, "loss_pct": None}
        self.corp_profiles = {
            "Servidores Windows": [53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5985, 5986],
            "Switches": [22, 23, 80, 443, 161, 162, 179, 4786],
            "Cámaras": [80, 443, 554, 8000, 8080],
            "Impresoras": [80, 443, 515, 631, 9100],
            "SCADA/OT": [102, 502, 20000, 44818, 47808],
        }
        
        # Crear interfaz principal
        self.create_main_interface()
        
    def setup_styles(self):
        """Configurar estilos personalizados"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Colores personalizados
        bg_color = '#0f0c29'
        fg_color = '#00ff00'
        accent_color = '#00ffff'
        
        style.configure('Title.TLabel', 
                       background=bg_color, 
                       foreground=fg_color, 
                       font=('Courier New', 20, 'bold'))
        
        style.configure('Tool.TButton',
                       background='#1a1a2e',
                       foreground=fg_color,
                       font=('Courier New', 10, 'bold'),
                       borderwidth=2,
                       relief='raised')
        
        style.map('Tool.TButton',
                 background=[('active', '#2a2a3e')],
                 foreground=[('active', accent_color)])
        
        style.configure('TNotebook', 
                       background=bg_color,
                       borderwidth=0)
        
        style.configure('TNotebook.Tab',
                       background='#1a1a2e',
                       foreground=fg_color,
                       padding=[20, 10],
                       font=('Courier New', 9, 'bold'))
        
        style.map('TNotebook.Tab',
                 background=[('selected', '#2a2a3e')],
                 foreground=[('selected', accent_color)])
        
    def create_main_interface(self):
        """Crear la interfaz principal"""
        # Frame superior con título
        header_frame = tk.Frame(self.root, bg='#0f0c29', height=80)
        header_frame.pack(fill='x', padx=10, pady=10)
        
        title_label = tk.Label(header_frame,
                              text="NETWORK TOOLS",
                              bg='#0f0c29',
                              fg='#00ff00',
                              font=('Courier New', 20, 'bold'))
        title_label.pack()
        
        subtitle_label = tk.Label(header_frame,
                                 text="Herramientas Profesionales de Análisis de Redes",
                                 bg='#0f0c29',
                                 fg='#00ffaa',
                                 font=('Courier New', 10))
        subtitle_label.pack()

        # Panel de operador / ticket
        meta_frame = tk.Frame(header_frame, bg='#0f0c29')
        meta_frame.pack(fill='x', pady=5)
        meta_frame.grid_columnconfigure(7, weight=1)

        tk.Label(meta_frame, text="Operador:", bg='#0f0c29', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=4, pady=2, sticky='w')
        self.operator_entry = tk.Entry(meta_frame, width=16, bg='#000', fg='#00ff00',
                                       font=('Courier New', 9), insertbackground='#00ff00')
        self.operator_entry.grid(row=0, column=1, padx=4, pady=2, sticky='w')

        tk.Label(meta_frame, text="Sector:", bg='#0f0c29', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=4, pady=2, sticky='w')
        self.sector_entry = tk.Entry(meta_frame, width=12, bg='#000', fg='#00ff00',
                                     font=('Courier New', 9), insertbackground='#00ff00')
        self.sector_entry.grid(row=0, column=3, padx=4, pady=2, sticky='w')

        tk.Label(meta_frame, text="Ticket #:", bg='#0f0c29', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=4, padx=4, pady=2, sticky='w')
        self.ticket_entry = tk.Entry(meta_frame, width=12, bg='#000', fg='#00ff00',
                                     font=('Courier New', 9), insertbackground='#00ff00')
        self.ticket_entry.grid(row=0, column=5, padx=4, pady=2, sticky='w')

        tk.Label(meta_frame, text="Motivo:", bg='#0f0c29', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=6, padx=4, pady=2, sticky='w')
        self.motivo_entry = tk.Entry(meta_frame, width=26, bg='#000', fg='#00ff00',
                                     font=('Courier New', 9), insertbackground='#00ff00')
        self.motivo_entry.grid(row=0, column=7, padx=4, pady=2, sticky='we')

        self.evidence_zip_var = tk.BooleanVar(value=True)
        tk.Checkbutton(meta_frame, text="ZIP", variable=self.evidence_zip_var,
                       bg='#0f0c29', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).grid(row=0, column=8, padx=6, pady=2, sticky='e')

        tk.Button(meta_frame, text="📦 EVIDENCIA",
                  command=self.generate_evidence_pack,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=0, column=9, padx=6, pady=2, sticky='e')
        
        # Notebook con pestañas (2 filas)
        self.notebook = TwoRowNotebook(self.root, bg='#0f0c29', fg='#00ff00', accent='#00ffff')
        self.notebook.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Crear todas las pestañas (ordenadas)
        self.create_local_posture_tab()
        self.create_ip_scanner_tab()
        self.create_port_scanner_tab()
        self.create_pro_scan_tab()
        self.create_ping_tab()
        self.create_adv_trace_tab()
        self.create_dns_tab()
        self.create_dns_pro_tab()
        self.create_subnet_tab()
        self.create_tls_tab()
        self.create_reachability_tab()
        self.create_snmp_tab()
        self.create_l2_tab()
        self.create_perf_tab()
        self.create_qos_tab()
        self.create_utilities_tab()
        self.create_whois_tab()
        self.create_wizard_tab()
        
        # Barra de estado
        self.status_bar = tk.Label(self.root,
                                   text="Listo",
                                   bg='#1a1a2e',
                                   fg='#00ff00',
                                   font=('Courier New', 9),
                                   anchor='w',
                                   relief='sunken')
        self.status_bar.pack(side='bottom', fill='x')
        
    def create_ip_scanner_tab(self):
        """Pestaña de escaneo de IPs en red"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🌐 ESCÁNER DE RED')
        
        # Frame de entrada
        input_frame = tk.LabelFrame(tab, text="Configuración de Escaneo",
                                   bg='#1a1a2e', fg='#00ff00',
                                   font=('Courier New', 10, 'bold'))
        input_frame.pack(fill='x', padx=10, pady=10)
        
        # Rango de IPs
        tk.Label(input_frame, text="Rango de Red:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.ip_range_entry = tk.Entry(input_frame, width=30,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 10),
                                       insertbackground='#00ff00')
        self.ip_range_entry.grid(row=0, column=1, padx=5, pady=5)
        self.ip_range_entry.insert(0, "192.168.1.0/24")
        
        # Botones
        btn_frame = tk.Frame(input_frame, bg='#1a1a2e')
        btn_frame.grid(row=0, column=2, padx=5, pady=5)
        
        tk.Button(btn_frame, text="🔍 ESCANEAR",
                 command=self.start_network_scan,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=2)
        
        tk.Button(btn_frame, text="⏹ DETENER",
                 command=self.stop_network_scan,
                 bg='#ff0000', fg='#fff',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=2)
        
        tk.Button(btn_frame, text="💾 EXPORTAR",
                 command=lambda: self.export_results(self.ip_scan_text),
                 bg='#00ffff', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=2)
        
        # Checkbox para opciones
        options_frame = tk.Frame(input_frame, bg='#1a1a2e')
        options_frame.grid(row=1, column=0, columnspan=3, padx=5, pady=5, sticky='w')
        
        self.resolve_hostnames = tk.BooleanVar(value=True)
        tk.Checkbutton(options_frame, text="Resolver nombres de host",
                      variable=self.resolve_hostnames,
                      bg='#1a1a2e', fg='#00ffaa',
                      selectcolor='#000',
                      font=('Courier New', 9)).pack(side='left', padx=10)
        
        self.detect_os = tk.BooleanVar(value=False)
        tk.Checkbutton(options_frame, text="Detección de SO (lento)",
                      variable=self.detect_os,
                      bg='#1a1a2e', fg='#00ffaa',
                      selectcolor='#000',
                      font=('Courier New', 9)).pack(side='left', padx=10)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Dispositivos Encontrados",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.ip_scan_text = scrolledtext.ScrolledText(result_frame,
                                                      bg='#000', fg='#00ff00',
                                                      font=('Courier New', 9),
                                                      insertbackground='#00ff00',
                                                      wrap='word')
        self.ip_scan_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("ip_scan", self.ip_scan_text)
        
    def create_port_scanner_tab(self):
        """Pestaña de escaneo de puertos"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🔍 PUERTOS')
        
        # Frame de configuración
        config_frame = tk.LabelFrame(tab, text="Configuración de Escaneo de Puertos",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)
        
        # Host objetivo
        tk.Label(config_frame, text="Host Objetivo:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.port_target_entry = tk.Entry(config_frame, width=30,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 10),
                                         insertbackground='#00ff00')
        self.port_target_entry.grid(row=0, column=1, padx=5, pady=5)
        
        # Preset de puertos
        tk.Label(config_frame, text="Tipo de Escaneo:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        
        self.port_preset = ttk.Combobox(config_frame, width=28,
                                       font=('Courier New', 9),
                                       state='readonly')
        self.port_preset.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.port_preset['values'] = (
            'Puertos Comunes (Top 100)',
            'Servicios Web (80, 443, 8080...)',
            'Servicios de Correo',
            'Bases de Datos',
            'Acceso Remoto (SSH, RDP, VNC)',
            'Rango Personalizado'
        )
        self.port_preset.current(0)
        self.port_preset.bind('<<ComboboxSelected>>', self.on_port_preset_change)

        # Perfil corporativo
        tk.Label(config_frame, text="Perfil Corporativo:",
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=2, column=0, padx=5, pady=5, sticky='w')

        self.corp_profile_cb = ttk.Combobox(config_frame, width=28,
                                            font=('Courier New', 9),
                                            state='readonly')
        self.corp_profile_cb.grid(row=2, column=1, padx=5, pady=5, sticky='w')
        self.corp_profile_cb['values'] = tuple(self.corp_profiles.keys())
        if self.corp_profiles:
            self.corp_profile_cb.current(0)
        self.corp_profile_cb.bind('<<ComboboxSelected>>', self.on_corp_profile_select)
        
        # Puertos personalizados
        tk.Label(config_frame, text="Puertos/Rango:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=3, column=0, padx=5, pady=5, sticky='w')
        
        self.custom_ports_entry = tk.Entry(config_frame, width=30,
                                          bg='#000', fg='#00ff00',
                                          font=('Courier New', 10),
                                          insertbackground='#00ff00',
                                          state='disabled')
        self.custom_ports_entry.grid(row=3, column=1, padx=5, pady=5)
        
        # Botones
        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=4, column=0, columnspan=2, pady=10)
        
        tk.Button(btn_frame, text="🔍 ESCANEAR PUERTOS",
                 command=self.start_port_scan,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(btn_frame, text="⏹ DETENER",
                 command=self.stop_port_scan,
                 bg='#ff0000', fg='#fff',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(btn_frame, text="💾 EXPORTAR",
                 command=lambda: self.export_results(self.port_scan_text),
                 bg='#00ffff', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="📁 CARGAR PERFIL",
                 command=self.load_port_profile,
                 bg='#00ffaa', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="💾 GUARDAR PERFIL",
                 command=self.save_port_profile,
                 bg='#00ffaa', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Resultados del Escaneo",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.port_scan_text = scrolledtext.ScrolledText(result_frame,
                                                       bg='#000', fg='#00ff00',
                                                       font=('Courier New', 9),
                                                       insertbackground='#00ff00',
                                                       wrap='word')
        self.port_scan_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("port_scan", self.port_scan_text)

    def create_pro_scan_tab(self):
        """Pestaña PRO SCAN (Scapy + Nmap)"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='⚡ PRO SCAN')

        config_frame = tk.LabelFrame(tab, text="Scapy + Nmap (FASE 1)",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Target/CIDR:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.pro_target_entry = tk.Entry(config_frame, width=28,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 9),
                                         insertbackground='#00ff00')
        self.pro_target_entry.grid(row=0, column=1, padx=5, pady=5, sticky='w')
        self.pro_target_entry.insert(0, "192.168.1.0/24")

        tk.Label(config_frame, text="Rango puertos:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.pro_ports_entry = tk.Entry(config_frame, width=16,
                                        bg='#000', fg='#00ff00',
                                        font=('Courier New', 9),
                                        insertbackground='#00ff00')
        self.pro_ports_entry.grid(row=0, column=3, padx=5, pady=5, sticky='w')
        self.pro_ports_entry.insert(0, "1-1000")

        tk.Label(config_frame, text="Nmap.exe:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.pro_nmap_path_entry = tk.Entry(config_frame, width=28,
                                            bg='#000', fg='#00ff00',
                                            font=('Courier New', 9),
                                            insertbackground='#00ff00')
        self.pro_nmap_path_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        tk.Button(config_frame, text="📂 BUSCAR",
                  command=self.select_nmap_path,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=1, column=2, padx=5, pady=5, sticky='w')

        options_frame = tk.Frame(config_frame, bg='#1a1a2e')
        options_frame.grid(row=2, column=0, columnspan=4, padx=5, pady=5, sticky='w')

        self.pro_version_var = tk.BooleanVar(value=True)
        tk.Checkbutton(options_frame, text="Version Detection (-sV)",
                       variable=self.pro_version_var,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=10)

        self.pro_os_var = tk.BooleanVar(value=False)
        tk.Checkbutton(options_frame, text="OS Detection (-O)",
                       variable=self.pro_os_var,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=10)

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=3, column=0, columnspan=4, pady=8)

        tk.Button(btn_frame, text="🔍 ARP SCAN",
                  command=self.start_arp_scan,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="🎯 SERVICE DETECT",
                  command=self.start_service_detect,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="🛡️ VULN SCAN",
                  command=self.start_vuln_scan,
                  bg='#ffcc00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="💻 OS DETECT",
                  command=self.start_os_detect,
                  bg='#00ffaa', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="⏹ DETENER",
                  command=self.stop_pro_scan,
                  bg='#ff0000', fg='#fff',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="💾 EXPORTAR",
                  command=lambda: self.export_results(self.pro_scan_text),
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados PRO SCAN",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.pro_scan_text = scrolledtext.ScrolledText(result_frame,
                                                       bg='#000', fg='#00ff00',
                                                       font=('Courier New', 9),
                                                       insertbackground='#00ff00',
                                                       wrap='word')
        self.pro_scan_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("pro_scan", self.pro_scan_text)
        
    def create_ping_tab(self):
        """Pestaña de Ping y Traceroute"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📶 PING')
        
        # Frame de configuración
        config_frame = tk.LabelFrame(tab, text="Configuración de Ping",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(config_frame, text="Host/IP:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.ping_target_entry = tk.Entry(config_frame, width=30,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 10),
                                         insertbackground='#00ff00')
        self.ping_target_entry.grid(row=0, column=1, padx=5, pady=5)
        
        tk.Label(config_frame, text="Cantidad:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        
        self.ping_count = tk.Spinbox(config_frame, from_=1, to=100, width=10,
                                    bg='#000', fg='#00ff00',
                                    font=('Courier New', 10),
                                    buttonbackground='#1a1a2e')
        self.ping_count.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.ping_count.delete(0, 'end')
        self.ping_count.insert(0, '4')
        
        # Botones
        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=2, column=0, columnspan=2, pady=10)
        
        tk.Button(btn_frame, text="🏓 PING",
                 command=self.execute_ping,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(btn_frame, text="🗺️ TRACEROUTE",
                 command=self.execute_traceroute,
                 bg='#00ffff', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(btn_frame, text="🔄 PING CONTINUO",
                 command=self.execute_continuous_ping,
                 bg='#ffff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Resultados",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.ping_text = scrolledtext.ScrolledText(result_frame,
                                                  bg='#000', fg='#00ff00',
                                                  font=('Courier New', 9),
                                                  insertbackground='#00ff00',
                                                  wrap='word')
        self.ping_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("ping", self.ping_text)
        
    def create_dns_tab(self):
        """Pestaña de consultas DNS"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📡 DNS')
        
        # Frame de configuración
        config_frame = tk.LabelFrame(tab, text="Configuración DNS Lookup",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(config_frame, text="Dominio:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.dns_domain_entry = tk.Entry(config_frame, width=30,
                                        bg='#000', fg='#00ff00',
                                        font=('Courier New', 10),
                                        insertbackground='#00ff00')
        self.dns_domain_entry.grid(row=0, column=1, padx=5, pady=5)
        
        tk.Label(config_frame, text="Tipo de Registro:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        
        self.dns_record_type = ttk.Combobox(config_frame, width=28,
                                           font=('Courier New', 9),
                                           state='readonly')
        self.dns_record_type.grid(row=1, column=1, padx=5, pady=5)
        self.dns_record_type['values'] = ('A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'TODOS')
        self.dns_record_type.current(0)
        
        # Botones
        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=2, column=0, columnspan=2, pady=10)
        
        tk.Button(btn_frame, text="🔍 CONSULTAR DNS",
                 command=self.perform_dns_lookup,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(btn_frame, text="🔄 REVERSE DNS",
                 command=self.perform_reverse_dns,
                 bg='#00ffff', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Resultados DNS",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.dns_text = scrolledtext.ScrolledText(result_frame,
                                                 bg='#000', fg='#00ff00',
                                                 font=('Courier New', 9),
                                                 insertbackground='#00ff00',
                                                 wrap='word')
        self.dns_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("dns", self.dns_text)
        
    def create_subnet_tab(self):
        """Pestaña de calculadora de subredes"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🔢 SUBNETS')
        
        # Frame de entrada
        input_frame = tk.LabelFrame(tab, text="Calculadora de Subredes",
                                   bg='#1a1a2e', fg='#00ff00',
                                   font=('Courier New', 10, 'bold'))
        input_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(input_frame, text="IP/CIDR:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.subnet_input = tk.Entry(input_frame, width=30,
                                    bg='#000', fg='#00ff00',
                                    font=('Courier New', 10),
                                    insertbackground='#00ff00')
        self.subnet_input.grid(row=0, column=1, padx=5, pady=5)
        self.subnet_input.insert(0, "192.168.1.0/24")
        
        tk.Button(input_frame, text="🔢 CALCULAR",
                 command=self.calculate_subnet,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').grid(row=0, column=2, padx=5, pady=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Información de Subred",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.subnet_text = scrolledtext.ScrolledText(result_frame,
                                                    bg='#000', fg='#00ff00',
                                                    font=('Courier New', 9),
                                                    insertbackground='#00ff00',
                                                    wrap='word')
        self.subnet_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("subnet", self.subnet_text)
        
    def create_whois_tab(self):
        """Pestaña de WHOIS"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📝 WHOIS')
        
        # Frame de entrada
        input_frame = tk.LabelFrame(tab, text="Consulta WHOIS",
                                   bg='#1a1a2e', fg='#00ff00',
                                   font=('Courier New', 10, 'bold'))
        input_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(input_frame, text="Dominio/IP:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        
        self.whois_input = tk.Entry(input_frame, width=30,
                                   bg='#000', fg='#00ff00',
                                   font=('Courier New', 10),
                                   insertbackground='#00ff00')
        self.whois_input.grid(row=0, column=1, padx=5, pady=5)
        
        tk.Button(input_frame, text="🔍 CONSULTAR",
                 command=self.perform_whois,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').grid(row=0, column=2, padx=5, pady=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Información WHOIS",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.whois_text = scrolledtext.ScrolledText(result_frame,
                                                   bg='#000', fg='#00ff00',
                                                   font=('Courier New', 9),
                                                   insertbackground='#00ff00',
                                                   wrap='word')
        self.whois_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("whois", self.whois_text)
        
    def create_utilities_tab(self):
        """Pestaña de utilidades varias"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🔧 UTILIDADES')
        
        # Frame para IP Info
        ipinfo_frame = tk.LabelFrame(tab, text="Información de IP",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        ipinfo_frame.pack(fill='x', padx=10, pady=10)
        
        ip_frame = tk.Frame(ipinfo_frame, bg='#1a1a2e')
        ip_frame.pack(fill='x', padx=5, pady=5)
        
        tk.Label(ip_frame, text="IP:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).pack(side='left', padx=5)
        
        self.ipinfo_entry = tk.Entry(ip_frame, width=25,
                                    bg='#000', fg='#00ff00',
                                    font=('Courier New', 10),
                                    insertbackground='#00ff00')
        self.ipinfo_entry.pack(side='left', padx=5)
        
        tk.Button(ip_frame, text="ℹ️ INFO IP",
                 command=self.get_ip_info,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        tk.Button(ip_frame, text="🌍 MI IP PÚBLICA",
                 command=self.get_my_public_ip,
                 bg='#00ffff', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Frame para conversiones
        convert_frame = tk.LabelFrame(tab, text="Conversor de IP",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        convert_frame.pack(fill='x', padx=10, pady=10)
        
        conv_input_frame = tk.Frame(convert_frame, bg='#1a1a2e')
        conv_input_frame.pack(fill='x', padx=5, pady=5)
        
        tk.Label(conv_input_frame, text="IP/Decimal:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).pack(side='left', padx=5)
        
        self.convert_entry = tk.Entry(conv_input_frame, width=25,
                                     bg='#000', fg='#00ff00',
                                     font=('Courier New', 10),
                                     insertbackground='#00ff00')
        self.convert_entry.pack(side='left', padx=5)
        
        tk.Button(conv_input_frame, text="🔄 CONVERTIR",
                 command=self.convert_ip,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Frame para MAC lookup
        mac_frame = tk.LabelFrame(tab, text="MAC Address Lookup",
                                 bg='#1a1a2e', fg='#00ff00',
                                 font=('Courier New', 10, 'bold'))
        mac_frame.pack(fill='x', padx=10, pady=10)
        
        mac_input_frame = tk.Frame(mac_frame, bg='#1a1a2e')
        mac_input_frame.pack(fill='x', padx=5, pady=5)
        
        tk.Label(mac_input_frame, text="MAC:", 
                bg='#1a1a2e', fg='#00ffaa',
                font=('Courier New', 9)).pack(side='left', padx=5)
        
        self.mac_entry = tk.Entry(mac_input_frame, width=25,
                                 bg='#000', fg='#00ff00',
                                 font=('Courier New', 10),
                                 insertbackground='#00ff00')
        self.mac_entry.pack(side='left', padx=5)
        
        tk.Button(mac_input_frame, text="🔍 BUSCAR",
                 command=self.lookup_mac,
                 bg='#00ff00', fg='#000',
                 font=('Courier New', 9, 'bold'),
                 cursor='hand2').pack(side='left', padx=5)
        
        # Área de resultados
        result_frame = tk.LabelFrame(tab, text="Resultados",
                                    bg='#1a1a2e', fg='#00ff00',
                                    font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.utilities_text = scrolledtext.ScrolledText(result_frame,
                                                       bg='#000', fg='#00ff00',
                                                       font=('Courier New', 9),
                                                       insertbackground='#00ff00',
                                                       wrap='word')
        self.utilities_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("utilities", self.utilities_text)

    def create_local_posture_tab(self):
        """Pestaña de postura local del equipo"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🖥️ POSTURA LOCAL')

        control_frame = tk.LabelFrame(tab, text="Postura del equipo (evidencia)",
                                      bg='#1a1a2e', fg='#00ff00',
                                      font=('Courier New', 10, 'bold'))
        control_frame.pack(fill='x', padx=10, pady=10)

        tk.Button(control_frame, text="🧭 CAPTURAR",
                  command=self.capture_local_posture,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(control_frame, text="💾 EXPORTAR",
                  command=lambda: self.export_results(self.local_posture_text),
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados de postura local",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.local_posture_text = scrolledtext.ScrolledText(result_frame,
                                                           bg='#000', fg='#00ff00',
                                                           font=('Courier New', 9),
                                                           insertbackground='#00ff00',
                                                           wrap='word')
        self.local_posture_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("local_posture", self.local_posture_text)

    def create_adv_trace_tab(self):
        """Pestaña de traceroute avanzado"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🌐 TRACE PRO')

        config_frame = tk.LabelFrame(tab, text="Traceroute avanzado + Path Test",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Host:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.adv_trace_target_entry = tk.Entry(config_frame, width=30,
                                               bg='#000', fg='#00ff00',
                                               font=('Courier New', 10),
                                               insertbackground='#00ff00')
        self.adv_trace_target_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(config_frame, text="Puerto TCP:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.adv_trace_port_entry = tk.Entry(config_frame, width=10,
                                             bg='#000', fg='#00ff00',
                                             font=('Courier New', 10),
                                             insertbackground='#00ff00')
        self.adv_trace_port_entry.grid(row=0, column=3, padx=5, pady=5)
        self.adv_trace_port_entry.insert(0, "443")

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=1, column=0, columnspan=4, pady=8)

        tk.Button(btn_frame, text="🛰️ MTR/PATHPING",
                  command=self.run_mtr_or_pathping,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="📏 PATH MTU",
                  command=self.run_path_mtu_test,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="🔌 TCP TRACEROUTE",
                  command=self.run_tcp_traceroute,
                  bg='#ffff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados Trace Pro",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.adv_trace_text = scrolledtext.ScrolledText(result_frame,
                                                        bg='#000', fg='#00ff00',
                                                        font=('Courier New', 9),
                                                        insertbackground='#00ff00',
                                                        wrap='word')
        self.adv_trace_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("trace_pro", self.adv_trace_text)

    def create_dns_pro_tab(self):
        """Pestaña DNS profesional"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📡 DNS PRO')

        config_frame = tk.LabelFrame(tab, text="Comparador multi-resolver",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Dominio:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.dns_pro_domain_entry = tk.Entry(config_frame, width=30,
                                             bg='#000', fg='#00ff00',
                                             font=('Courier New', 10),
                                             insertbackground='#00ff00')
        self.dns_pro_domain_entry.grid(row=0, column=1, padx=5, pady=5)

        resolver_frame = tk.Frame(config_frame, bg='#1a1a2e')
        resolver_frame.grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.dns_resolver_system = tk.BooleanVar(value=True)
        self.dns_resolver_cf = tk.BooleanVar(value=True)
        self.dns_resolver_google = tk.BooleanVar(value=True)
        tk.Checkbutton(resolver_frame, text="Local", variable=self.dns_resolver_system,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=4)
        tk.Checkbutton(resolver_frame, text="1.1.1.1", variable=self.dns_resolver_cf,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=4)
        tk.Checkbutton(resolver_frame, text="8.8.8.8", variable=self.dns_resolver_google,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=4)

        tk.Label(config_frame, text="DKIM selector:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.dns_dkim_selector_entry = tk.Entry(config_frame, width=15,
                                                bg='#000', fg='#00ff00',
                                                font=('Courier New', 10),
                                                insertbackground='#00ff00')
        self.dns_dkim_selector_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.dns_dkim_selector_entry.insert(0, "default")

        tk.Label(config_frame, text="SRV:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=2, padx=5, pady=5, sticky='w')
        self.dns_srv_entry = tk.Entry(config_frame, width=24,
                                      bg='#000', fg='#00ff00',
                                      font=('Courier New', 10),
                                      insertbackground='#00ff00')
        self.dns_srv_entry.grid(row=1, column=3, padx=5, pady=5, sticky='w')
        self.dns_srv_entry.insert(0, "_ldap._tcp.dc._msdcs")

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=2, column=0, columnspan=4, pady=8)

        tk.Button(btn_frame, text="🔍 COMPARAR",
                  command=self.compare_dns_resolvers,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        tk.Button(btn_frame, text="✅ VALIDAR REGISTROS",
                  command=self.validate_dns_records,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados DNS Pro",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.dns_pro_text = scrolledtext.ScrolledText(result_frame,
                                                      bg='#000', fg='#00ff00',
                                                      font=('Courier New', 9),
                                                      insertbackground='#00ff00',
                                                      wrap='word')
        self.dns_pro_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("dns_pro", self.dns_pro_text)

    def create_tls_tab(self):
        """Pestaña TLS/Cert Checker"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🔐 TLS CERT')

        config_frame = tk.LabelFrame(tab, text="TLS / Cert Checker",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Host:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.tls_host_entry = tk.Entry(config_frame, width=30,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 10),
                                       insertbackground='#00ff00')
        self.tls_host_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(config_frame, text="Puerto:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.tls_port_entry = tk.Entry(config_frame, width=10,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 10),
                                       insertbackground='#00ff00')
        self.tls_port_entry.grid(row=0, column=3, padx=5, pady=5)
        self.tls_port_entry.insert(0, "443")

        tk.Button(config_frame, text="🔍 VERIFICAR",
                  command=self.check_tls_cert,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=1, column=0, columnspan=4, padx=5, pady=5)

        result_frame = tk.LabelFrame(tab, text="Resultados TLS",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.tls_text = scrolledtext.ScrolledText(result_frame,
                                                  bg='#000', fg='#00ff00',
                                                  font=('Courier New', 9),
                                                  insertbackground='#00ff00',
                                                  wrap='word')
        self.tls_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("tls", self.tls_text)

    def create_reachability_tab(self):
        """Pestaña de matriz de conectividad"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🧱 MATRIX')

        config_frame = tk.LabelFrame(tab, text="Firewall / Reachability Matrix",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Hosts (uno por línea):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')

        self.matrix_hosts_text = scrolledtext.ScrolledText(config_frame,
                                                           width=40, height=4,
                                                           bg='#000', fg='#00ff00',
                                                           font=('Courier New', 9),
                                                           insertbackground='#00ff00',
                                                           wrap='word')
        self.matrix_hosts_text.grid(row=1, column=0, columnspan=3, padx=5, pady=5, sticky='we')

        options_frame = tk.Frame(config_frame, bg='#1a1a2e')
        options_frame.grid(row=0, column=3, rowspan=2, padx=5, pady=5, sticky='w')

        self.matrix_checks = {
            "icmp": tk.BooleanVar(value=True),
            "tcp_80": tk.BooleanVar(value=True),
            "tcp_443": tk.BooleanVar(value=True),
            "dns": tk.BooleanVar(value=True),
            "http": tk.BooleanVar(value=False),
            "smb": tk.BooleanVar(value=True),
            "rdp": tk.BooleanVar(value=True),
        }
        tk.Checkbutton(options_frame, text="ICMP", variable=self.matrix_checks["icmp"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="TCP 80", variable=self.matrix_checks["tcp_80"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="TCP 443", variable=self.matrix_checks["tcp_443"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="DNS Query", variable=self.matrix_checks["dns"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="HTTP GET", variable=self.matrix_checks["http"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="SMB 445", variable=self.matrix_checks["smb"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')
        tk.Checkbutton(options_frame, text="RDP 3389", variable=self.matrix_checks["rdp"],
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(anchor='w')

        tk.Label(config_frame, text="TCP custom:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=2, column=0, padx=5, pady=5, sticky='w')
        self.matrix_custom_ports_entry = tk.Entry(config_frame, width=30,
                                                  bg='#000', fg='#00ff00',
                                                  font=('Courier New', 9),
                                                  insertbackground='#00ff00')
        self.matrix_custom_ports_entry.grid(row=2, column=1, padx=5, pady=5, sticky='w')
        self.matrix_custom_ports_entry.insert(0, "22,135,139,445,3389")

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=2, column=2, columnspan=2, padx=5, pady=5, sticky='e')
        tk.Button(btn_frame, text="▶ EJECUTAR",
                  command=self.run_reachability_matrix,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)
        tk.Button(btn_frame, text="💾 EXPORTAR",
                  command=lambda: self.export_results(self.reachability_text),
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Matriz de conectividad",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.reachability_text = scrolledtext.ScrolledText(result_frame,
                                                           bg='#000', fg='#00ff00',
                                                           font=('Courier New', 9),
                                                           insertbackground='#00ff00',
                                                           wrap='word')
        self.reachability_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("reachability", self.reachability_text)

    def create_snmp_tab(self):
        """Pestaña SNMP Quick Check"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📟 SNMP')

        config_frame = tk.LabelFrame(tab, text="SNMP Quick Check",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="IP/Host:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.snmp_host_entry = tk.Entry(config_frame, width=24,
                                        bg='#000', fg='#00ff00',
                                        font=('Courier New', 9),
                                        insertbackground='#00ff00')
        self.snmp_host_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(config_frame, text="Community:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.snmp_community_entry = tk.Entry(config_frame, width=14,
                                             bg='#000', fg='#00ff00',
                                             font=('Courier New', 9),
                                             insertbackground='#00ff00')
        self.snmp_community_entry.grid(row=0, column=3, padx=5, pady=5)
        self.snmp_community_entry.insert(0, "public")

        tk.Label(config_frame, text="Puerto:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.snmp_port_entry = tk.Entry(config_frame, width=8,
                                        bg='#000', fg='#00ff00',
                                        font=('Courier New', 9),
                                        insertbackground='#00ff00')
        self.snmp_port_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.snmp_port_entry.insert(0, "161")

        tk.Label(config_frame, text="Timeout(s):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=2, padx=5, pady=5, sticky='w')
        self.snmp_timeout_entry = tk.Entry(config_frame, width=8,
                                           bg='#000', fg='#00ff00',
                                           font=('Courier New', 9),
                                           insertbackground='#00ff00')
        self.snmp_timeout_entry.grid(row=1, column=3, padx=5, pady=5, sticky='w')
        self.snmp_timeout_entry.insert(0, "2")

        tk.Button(config_frame, text="⚙️ QUICK CHECK",
                  command=self.run_snmp_quick_check,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=2, column=0, columnspan=4, pady=6)

        result_frame = tk.LabelFrame(tab, text="Resultados SNMP",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.snmp_text = scrolledtext.ScrolledText(result_frame,
                                                   bg='#000', fg='#00ff00',
                                                   font=('Courier New', 9),
                                                   insertbackground='#00ff00',
                                                   wrap='word')
        self.snmp_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("snmp", self.snmp_text)

    def create_l2_tab(self):
        """Pestaña de descubrimiento L2"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🧭 L2 DISCOVERY')

        config_frame = tk.LabelFrame(tab, text="LLDP / CDP + ARP/MAC vía SNMP",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Switch/IP:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.l2_host_entry = tk.Entry(config_frame, width=24,
                                      bg='#000', fg='#00ff00',
                                      font=('Courier New', 9),
                                      insertbackground='#00ff00')
        self.l2_host_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(config_frame, text="Community:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.l2_community_entry = tk.Entry(config_frame, width=14,
                                           bg='#000', fg='#00ff00',
                                           font=('Courier New', 9),
                                           insertbackground='#00ff00')
        self.l2_community_entry.grid(row=0, column=3, padx=5, pady=5)
        self.l2_community_entry.insert(0, "public")

        tk.Label(config_frame, text="Puerto:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.l2_port_entry = tk.Entry(config_frame, width=8,
                                      bg='#000', fg='#00ff00',
                                      font=('Courier New', 9),
                                      insertbackground='#00ff00')
        self.l2_port_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.l2_port_entry.insert(0, "161")

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=1, column=2, columnspan=2, padx=5, pady=5, sticky='e')
        tk.Button(btn_frame, text="🧭 LLDP/CDP",
                  command=self.run_l2_neighbors,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)
        tk.Button(btn_frame, text="📶 MAC/ARP",
                  command=self.run_l2_mac_table,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados L2",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.l2_text = scrolledtext.ScrolledText(result_frame,
                                                 bg='#000', fg='#00ff00',
                                                 font=('Courier New', 9),
                                                 insertbackground='#00ff00',
                                                 wrap='word')
        self.l2_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("l2", self.l2_text)

    def create_perf_tab(self):
        """Pestaña de performance LAN (iperf3)"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='⚡ PERF LAN')

        config_frame = tk.LabelFrame(tab, text="iperf3 wrapper",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Servidor:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.iperf_host_entry = tk.Entry(config_frame, width=24,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 9),
                                         insertbackground='#00ff00')
        self.iperf_host_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(config_frame, text="Puerto:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.iperf_port_entry = tk.Entry(config_frame, width=8,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 9),
                                         insertbackground='#00ff00')
        self.iperf_port_entry.grid(row=0, column=3, padx=5, pady=5)
        self.iperf_port_entry.insert(0, "5201")

        tk.Label(config_frame, text="Ruta iperf3.exe:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.iperf_path_entry = tk.Entry(config_frame, width=24,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 9),
                                         insertbackground='#00ff00')
        self.iperf_path_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        tk.Button(config_frame, text="📂 BUSCAR",
                  command=self.select_iperf_path,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=1, column=2, padx=5, pady=5, sticky='w')

        tk.Label(config_frame, text="Duración(s):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=2, column=0, padx=5, pady=5, sticky='w')
        self.iperf_time_entry = tk.Entry(config_frame, width=8,
                                         bg='#000', fg='#00ff00',
                                         font=('Courier New', 9),
                                         insertbackground='#00ff00')
        self.iperf_time_entry.grid(row=2, column=1, padx=5, pady=5, sticky='w')
        self.iperf_time_entry.insert(0, "10")

        tk.Label(config_frame, text="Ancho UDP:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=2, column=2, padx=5, pady=5, sticky='w')
        self.iperf_bw_entry = tk.Entry(config_frame, width=10,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 9),
                                       insertbackground='#00ff00')
        self.iperf_bw_entry.grid(row=2, column=3, padx=5, pady=5, sticky='w')
        self.iperf_bw_entry.insert(0, "50M")

        proto_frame = tk.Frame(config_frame, bg='#1a1a2e')
        proto_frame.grid(row=3, column=0, columnspan=4, pady=6, sticky='w')
        self.iperf_proto = tk.StringVar(value="TCP")
        tk.Radiobutton(proto_frame, text="TCP", variable=self.iperf_proto, value="TCP",
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=6)
        tk.Radiobutton(proto_frame, text="UDP", variable=self.iperf_proto, value="UDP",
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=6)

        self.iperf_reverse = tk.BooleanVar(value=False)
        tk.Checkbutton(proto_frame, text="Reverse", variable=self.iperf_reverse,
                       bg='#1a1a2e', fg='#00ffaa', selectcolor='#000',
                       font=('Courier New', 9)).pack(side='left', padx=10)

        tk.Button(config_frame, text="⚡ EJECUTAR IPERF3",
                  command=self.run_iperf3,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=4, column=0, columnspan=4, pady=6)

        result_frame = tk.LabelFrame(tab, text="Resultados Perf LAN",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.perf_text = scrolledtext.ScrolledText(result_frame,
                                                   bg='#000', fg='#00ff00',
                                                   font=('Courier New', 9),
                                                   insertbackground='#00ff00',
                                                   wrap='word')
        self.perf_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("perf", self.perf_text)

    def create_qos_tab(self):
        """Pestaña QoS: Latencia TCP, jitter y MOS"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='📶 QoS')

        config_frame = tk.LabelFrame(tab, text="Latencia, Jitter y MOS",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Host:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.qos_host_entry = tk.Entry(config_frame, width=22,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 9),
                                       insertbackground='#00ff00')
        self.qos_host_entry.grid(row=0, column=1, padx=5, pady=5, sticky='w')
        self.qos_host_entry.insert(0, "8.8.8.8")

        tk.Label(config_frame, text="Puerto:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=2, padx=5, pady=5, sticky='w')
        self.qos_port_entry = tk.Entry(config_frame, width=8,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 9),
                                       insertbackground='#00ff00')
        self.qos_port_entry.grid(row=0, column=3, padx=5, pady=5, sticky='w')
        self.qos_port_entry.insert(0, "443")

        tk.Label(config_frame, text="Runs:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.qos_runs_entry = tk.Entry(config_frame, width=8,
                                       bg='#000', fg='#00ff00',
                                       font=('Courier New', 9),
                                       insertbackground='#00ff00')
        self.qos_runs_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')
        self.qos_runs_entry.insert(0, "10")

        tk.Label(config_frame, text="Timeout(s):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=2, padx=5, pady=5, sticky='w')
        self.qos_timeout_entry = tk.Entry(config_frame, width=8,
                                          bg='#000', fg='#00ff00',
                                          font=('Courier New', 9),
                                          insertbackground='#00ff00')
        self.qos_timeout_entry.grid(row=1, column=3, padx=5, pady=5, sticky='w')
        self.qos_timeout_entry.insert(0, "2.5")

        btn_frame = tk.Frame(config_frame, bg='#1a1a2e')
        btn_frame.grid(row=2, column=0, columnspan=4, pady=8)
        tk.Button(btn_frame, text="🔌 TCP Latency",
                  command=self.start_tcp_latency,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)
        tk.Button(btn_frame, text="📡 Jitter (ICMP)",
                  command=self.start_icmp_jitter,
                  bg='#00ffff', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)
        tk.Button(btn_frame, text="🎧 MOS Score",
                  command=self.calc_mos_from_fields,
                  bg='#ffcc00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').pack(side='left', padx=5)

        mos_frame = tk.Frame(config_frame, bg='#1a1a2e')
        mos_frame.grid(row=3, column=0, columnspan=4, pady=5, sticky='w')
        tk.Label(mos_frame, text="Latency(ms):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).pack(side='left', padx=5)
        self.mos_latency_entry = tk.Entry(mos_frame, width=8, bg='#000', fg='#00ff00',
                                          font=('Courier New', 9), insertbackground='#00ff00')
        self.mos_latency_entry.pack(side='left', padx=5)
        tk.Label(mos_frame, text="Jitter(ms):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).pack(side='left', padx=5)
        self.mos_jitter_entry = tk.Entry(mos_frame, width=8, bg='#000', fg='#00ff00',
                                         font=('Courier New', 9), insertbackground='#00ff00')
        self.mos_jitter_entry.pack(side='left', padx=5)
        tk.Label(mos_frame, text="Loss(%):", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).pack(side='left', padx=5)
        self.mos_loss_entry = tk.Entry(mos_frame, width=8, bg='#000', fg='#00ff00',
                                       font=('Courier New', 9), insertbackground='#00ff00')
        self.mos_loss_entry.pack(side='left', padx=5)

        result_frame = tk.LabelFrame(tab, text="Resultados QoS",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.qos_text = scrolledtext.ScrolledText(result_frame,
                                                  bg='#000', fg='#00ff00',
                                                  font=('Courier New', 9),
                                                  insertbackground='#00ff00',
                                                  wrap='word')
        self.qos_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("qos", self.qos_text)

    def create_wizard_tab(self):
        """Pestaña de diagnóstico guiado"""
        tab = tk.Frame(self.notebook.content, bg='#0f0c29')
        self.notebook.add(tab, text='🧠 WIZARD')

        config_frame = tk.LabelFrame(tab, text="Diagnóstico guiado",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        config_frame.pack(fill='x', padx=10, pady=10)

        tk.Label(config_frame, text="Escenario:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=0, column=0, padx=5, pady=5, sticky='w')
        self.wizard_scenario = ttk.Combobox(config_frame, width=30,
                                            font=('Courier New', 9),
                                            state='readonly')
        self.wizard_scenario.grid(row=0, column=1, padx=5, pady=5, sticky='w')
        self.wizard_scenario['values'] = (
            'No tengo internet',
            'No resuelve DNS',
            'Servicio HTTPS caído',
            'RDP no conecta',
            'Wi-Fi lento'
        )
        self.wizard_scenario.current(0)

        tk.Label(config_frame, text="Host objetivo:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=1, column=0, padx=5, pady=5, sticky='w')
        self.wizard_target_entry = tk.Entry(config_frame, width=30,
                                            bg='#000', fg='#00ff00',
                                            font=('Courier New', 9),
                                            insertbackground='#00ff00')
        self.wizard_target_entry.grid(row=1, column=1, padx=5, pady=5, sticky='w')

        tk.Label(config_frame, text="Dominio DNS:", bg='#1a1a2e', fg='#00ffaa',
                 font=('Courier New', 9)).grid(row=2, column=0, padx=5, pady=5, sticky='w')
        self.wizard_domain_entry = tk.Entry(config_frame, width=30,
                                            bg='#000', fg='#00ff00',
                                            font=('Courier New', 9),
                                            insertbackground='#00ff00')
        self.wizard_domain_entry.grid(row=2, column=1, padx=5, pady=5, sticky='w')
        self.wizard_domain_entry.insert(0, "example.com")

        tk.Button(config_frame, text="▶ EJECUTAR DIAGNÓSTICO",
                  command=self.run_guided_diagnosis,
                  bg='#00ff00', fg='#000',
                  font=('Courier New', 9, 'bold'),
                  cursor='hand2').grid(row=3, column=0, columnspan=2, pady=6)

        result_frame = tk.LabelFrame(tab, text="Resultados Wizard",
                                     bg='#1a1a2e', fg='#00ff00',
                                     font=('Courier New', 10, 'bold'))
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)

        self.wizard_text = scrolledtext.ScrolledText(result_frame,
                                                     bg='#000', fg='#00ff00',
                                                     font=('Courier New', 9),
                                                     insertbackground='#00ff00',
                                                     wrap='word')
        self.wizard_text.pack(fill='both', expand=True, padx=5, pady=5)
        self.register_output_widget("wizard", self.wizard_text)
        
    # ==================== MÉTODOS DE FUNCIONALIDAD ====================

    def register_output_widget(self, name, widget):
        """Registrar widget de salida para evidencia/logs"""
        self.output_widgets[name] = widget
        try:
            widget._module_name = name  # tipo: ignore[attr-defined]
        except Exception:
            pass

    def log_event(self, module, message, level="INFO"):
        """Registrar eventos para evidencia"""
        try:
            self.log_entries.append({
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "level": level,
                "module": module,
                "message": str(message),
            })
        except Exception:
            pass
    
    def update_status(self, message):
        """Actualizar barra de estado"""
        self.status_bar.config(text=message)
        self.root.update_idletasks()
        self.log_event("status", message)
        
    def append_text(self, widget, text, tag=None):
        """Agregar texto a un widget de texto"""
        widget.insert('end', text + '\n')
        widget.see('end')
        self.root.update_idletasks()
        module = getattr(widget, "_module_name", "output")
        self.log_event(module, text)
        
    def clear_text(self, widget):
        """Limpiar widget de texto"""
        widget.delete('1.0', 'end')

    def parse_ports_input(self, text):
        """Parsear lista/rango de puertos"""
        ports = []
        if not text:
            raise ValueError("Debes ingresar puertos o rango.")
        for part in text.split(','):
            part = part.strip()
            if not part:
                continue
            if '-' in part:
                try:
                    start, end = map(int, part.split('-'))
                except Exception:
                    raise ValueError(f"Rango inválido: {part}")
                if start < 1 or end > 65535 or start > end:
                    raise ValueError(f"Rango fuera de rango válido: {part}")
                ports.extend(range(start, end + 1))
            else:
                try:
                    p = int(part)
                except Exception:
                    raise ValueError(f"Puerto inválido: {part}")
                if p < 1 or p > 65535:
                    raise ValueError(f"Puerto fuera de rango: {p}")
                ports.append(p)
        return sorted(set(ports))

    def run_command_capture(self, command, timeout=20):
        """Ejecutar comando y devolver salida"""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=isinstance(command, str),
                **self._subprocess_kwargs()
            )
            out = result.stdout or ""
            err = result.stderr or ""
            return out.strip(), err.strip(), result.returncode
        except Exception as e:
            return "", str(e), 1

    def run_command_stream(self, command, output_widget, timeout=None):
        """Ejecutar comando y streamear salida"""
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                shell=isinstance(command, str),
                **self._subprocess_kwargs()
            )
            for line in process.stdout:
                self.append_text(output_widget, line.strip())
            process.wait(timeout=timeout)
            return process.returncode
        except Exception as e:
            self.append_text(output_widget, f"❌ Error ejecutando comando: {e}")
            return 1

    def _subprocess_kwargs(self):
        """Ocultar ventanas de consola en Windows"""
        if platform.system().lower() != "windows":
            return {}
        kwargs = {}
        try:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        except Exception:
            pass
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            kwargs["startupinfo"] = si
        except Exception:
            pass
        return kwargs

    def parse_ipconfig_all(self, text):
        """Parseo simple de ipconfig /all (DNS por interfaz y gateway por adaptador)"""
        adapters = []
        current = None
        current_key = None
        for raw in text.splitlines():
            line = raw.rstrip()
            if not line.strip():
                current_key = None
                continue

            # Header de adaptador: línea sin indent y termina en ":"
            if line and not line.startswith(" ") and line.endswith(":"):
                header = line.strip()
                if "Configuración IP" in header or "Windows IP Configuration" in header:
                    continue
                current = {
                    "name": header[:-1].strip(),
                    "ipv4": [],
                    "ipv6": [],
                    "mask": [],
                    "gateway": [],
                    "dns": [],
                    "dhcp": None,
                    "dhcp_server": None,
                    "dns_suffix": None,
                }
                adapters.append(current)
                current_key = None
                continue

            if current is None:
                continue

            if ":" in line:
                label, value = line.split(":", 1)
                label_clean = label.replace(".", "").strip().lower()
                value = value.strip()
                value = value.split("(")[0].strip() if value else value

                if "ipv4" in label_clean or "dirección ipv4" in label_clean or "direccion ipv4" in label_clean:
                    if value:
                        current["ipv4"].append(value)
                    current_key = "ipv4"
                elif "ipv6" in label_clean or "dirección ipv6" in label_clean or "direccion ipv6" in label_clean:
                    if value:
                        current["ipv6"].append(value)
                    current_key = "ipv6"
                elif "máscara de subred" in label_clean or "mascara de subred" in label_clean or "subnet mask" in label_clean:
                    if value:
                        current["mask"].append(value)
                    current_key = "mask"
                elif "puerta de enlace predeterminada" in label_clean or "default gateway" in label_clean:
                    if value:
                        current["gateway"].append(value)
                    current_key = "gateway"
                elif "servidores dns" in label_clean or "dns servers" in label_clean:
                    if value:
                        current["dns"].append(value)
                    current_key = "dns"
                elif label_clean.startswith("dhcp"):
                    current["dhcp"] = value
                    current_key = None
                elif "servidor dhcp" in label_clean or "dhcp server" in label_clean:
                    current["dhcp_server"] = value
                    current_key = None
                elif "sufijo dns" in label_clean or "dns suffix" in label_clean:
                    current["dns_suffix"] = value
                    current_key = None
                else:
                    current_key = None
                continue

            # Continuaciones (DNS/Gateway listados en líneas siguientes)
            if current_key in ("dns", "gateway") and line.strip():
                current[current_key].append(line.strip())

        return adapters
        
    # ==================== ESCANEO DE RED ====================
    
    def start_network_scan(self):
        """Iniciar escaneo de red en un hilo separado"""
        ip_range = self.ip_range_entry.get().strip()
        if not ip_range:
            messagebox.showerror("Error", "Ingresa un rango de red")
            return
            
        self.stop_scan = False
        self.clear_text(self.ip_scan_text)
        thread = threading.Thread(target=self.scan_network, args=(ip_range,))
        thread.daemon = True
        thread.start()
        
    def stop_network_scan(self):
        """Detener escaneo de red"""
        self.stop_scan = True
        self.update_status("Deteniendo escaneo...")
        
    def scan_network(self, ip_range):
        """Escanear red completa"""
        try:
            self.update_status(f"Escaneando {ip_range}...")
            self.append_text(self.ip_scan_text, "=" * 80)
            self.append_text(self.ip_scan_text, f"ESCANEO DE RED: {ip_range}")
            self.append_text(self.ip_scan_text, f"Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            self.append_text(self.ip_scan_text, "=" * 80 + "\n")
            
            # Parsear red
            network = ipaddress.ip_network(ip_range, strict=False)
            total_hosts = network.num_addresses - 2  # Excluir red y broadcast
            
            self.append_text(self.ip_scan_text, f"📊 Total de hosts a escanear: {total_hosts}\n")
            
            found_hosts = 0
            scanned = 0
            
            for ip in network.hosts():
                if self.stop_scan:
                    self.append_text(self.ip_scan_text, "\n⚠️ Escaneo detenido por el usuario")
                    break
                    
                scanned += 1
                ip_str = str(ip)
                
                # Actualizar progreso cada 10 hosts
                if scanned % 10 == 0:
                    progress = (scanned / total_hosts) * 100
                    self.update_status(f"Escaneando... {scanned}/{total_hosts} ({progress:.1f}%)")
                
                # Intentar ping rápido
                if self.ping_host(ip_str, timeout=1):
                    found_hosts += 1
                    hostname = "N/A"
                    
                    if self.resolve_hostnames.get():
                        try:
                            hostname = socket.gethostbyaddr(ip_str)[0]
                        except:
                            hostname = "No resuelto"
                    
                    self.append_text(self.ip_scan_text, 
                                   f"✓ {ip_str:15} | {hostname}")
                    
                    # Detección básica de SO (opcional)
                    if self.detect_os.get():
                        os_info = self.detect_os_ttl(ip_str)
                        if os_info:
                            self.append_text(self.ip_scan_text, f"  └─ SO probable: {os_info}")
                if self.scan_throttle:
                    time.sleep(self.scan_throttle)
            
            self.append_text(self.ip_scan_text, "\n" + "=" * 80)
            self.append_text(self.ip_scan_text, f"✓ Escaneo completado")
            self.append_text(self.ip_scan_text, f"📊 Hosts encontrados: {found_hosts}/{scanned}")
            self.append_text(self.ip_scan_text, f"⏱️  Finalizado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            self.append_text(self.ip_scan_text, "=" * 80)
            
            self.update_status(f"Escaneo completado: {found_hosts} hosts activos")
            
        except Exception as e:
            self.append_text(self.ip_scan_text, f"\n❌ Error: {str(e)}")
            self.update_status("Error en escaneo")
            
    def ping_host(self, host, timeout=1):
        """Hacer ping a un host (compatible con Windows/Linux)"""
        try:
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            timeout_param = '-w' if platform.system().lower() == 'windows' else '-W'
            
            command = ['ping', param, '1', timeout_param, str(timeout * 1000) if platform.system().lower() == 'windows' else str(timeout), host]
            
            result = subprocess.run(command, 
                                  stdout=subprocess.PIPE, 
                                  stderr=subprocess.PIPE,
                                  timeout=timeout + 1,
                                  **self._subprocess_kwargs())
            return result.returncode == 0
        except:
            return False
            
    def detect_os_ttl(self, host):
        """Detectar SO basado en TTL"""
        try:
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            result = subprocess.run(['ping', param, '1', host],
                                  capture_output=True,
                                  text=True,
                                  timeout=2,
                                  **self._subprocess_kwargs())
            
            # Buscar TTL en la salida
            ttl_match = re.search(r'[Tt][Tt][Ll]=(\d+)', result.stdout)
            if ttl_match:
                ttl = int(ttl_match.group(1))
                if ttl <= 64:
                    return "Linux/Unix"
                elif ttl <= 128:
                    return "Windows"
                else:
                    return "Cisco/Router"
        except:
            pass
        return None

    # ==================== POSTURA LOCAL ====================

    def capture_local_posture(self):
        """Capturar postura local en hilo"""
        self.clear_text(self.local_posture_text)
        thread = threading.Thread(target=self.run_local_posture)
        thread.daemon = True
        thread.start()

    def run_local_posture(self):
        """Ejecutar diagnóstico local"""
        try:
            self.update_status("Capturando postura local...")
            self.append_text(self.local_posture_text, "=" * 80)
            self.append_text(self.local_posture_text, "POSTURA LOCAL DEL EQUIPO")
            self.append_text(self.local_posture_text, f"Fecha/Hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            self.append_text(self.local_posture_text, f"Host: {socket.gethostname()}")
            self.append_text(self.local_posture_text, f"Usuario: {getpass.getuser()}")
            self.append_text(self.local_posture_text, f"SO: {platform.platform()}")
            self.append_text(self.local_posture_text, "=" * 80 + "\n")

            # Resumen por interfaces (psutil)
            if HAS_PSUTIL:
                self.append_text(self.local_posture_text, "📡 Interfaces (psutil):")
                stats = psutil.net_if_stats()
                addrs = psutil.net_if_addrs()
                for iface, addr_list in addrs.items():
                    self.append_text(self.local_posture_text, f"- {iface}")
                    for addr in addr_list:
                        if addr.family == socket.AF_INET:
                            self.append_text(self.local_posture_text, f"  IPv4: {addr.address} / {addr.netmask}")
                        elif addr.family == socket.AF_INET6:
                            self.append_text(self.local_posture_text, f"  IPv6: {addr.address}")
                    if iface in stats:
                        s = stats[iface]
                        duplex = getattr(s, "duplex", "N/A")
                        speed = getattr(s, "speed", "N/A")
                        self.append_text(self.local_posture_text, f"  Estado: {'UP' if s.isup else 'DOWN'} | MTU {s.mtu} | Speed {speed} Mbps | Duplex {duplex}")
                self.append_text(self.local_posture_text, "")
            else:
                self.append_text(self.local_posture_text, "⚠️ psutil no instalado (sin estado de NIC)")

            # Gateway y DNS (resumen)
            gateway = self.get_default_gateway()
            dns_servers = self.get_system_dns_servers()
            if gateway:
                self.append_text(self.local_posture_text, f"🚪 Gateway por defecto: {gateway}")
            if dns_servers:
                self.append_text(self.local_posture_text, f"🧭 DNS (sistema): {', '.join(dns_servers)}")
            self.append_text(self.local_posture_text, "")

            if platform.system().lower() == 'windows':
                # Parser fino de ipconfig /all
                out_ipconfig, _, _ = self.run_command_capture(["ipconfig", "/all"], timeout=20)
                if out_ipconfig:
                    adapters = self.parse_ipconfig_all(out_ipconfig)
                    self.append_text(self.local_posture_text, "🧩 Interfaces (ipconfig /all):")
                    for ad in adapters:
                        self.append_text(self.local_posture_text, f"- {ad['name']}")
                        if ad["ipv4"]:
                            self.append_text(self.local_posture_text, f"  IPv4: {', '.join(ad['ipv4'])}")
                        if ad["mask"]:
                            self.append_text(self.local_posture_text, f"  Máscara: {', '.join(ad['mask'])}")
                        if ad["gateway"]:
                            self.append_text(self.local_posture_text, f"  Gateway: {', '.join(ad['gateway'])}")
                        if ad["dns"]:
                            self.append_text(self.local_posture_text, f"  DNS: {', '.join(ad['dns'])}")
                        if ad.get("dhcp_server"):
                            self.append_text(self.local_posture_text, f"  DHCP Server: {ad['dhcp_server']}")
                        if ad.get("dns_suffix"):
                            self.append_text(self.local_posture_text, f"  DNS Suffix: {ad['dns_suffix']}")
                        if ad.get("dhcp"):
                            self.append_text(self.local_posture_text, f"  DHCP: {ad['dhcp']}")
                    self.append_text(self.local_posture_text, "")

                commands = [
                    ("IPCONFIG /ALL", ["ipconfig", "/all"]),
                    ("ROUTE PRINT", ["route", "print"]),
                    ("ARP -A", ["arp", "-a"]),
                    ("PROXY (WinHTTP)", ["netsh", "winhttp", "show", "proxy"]),
                ]
                services = ["Dhcp", "Dnscache", "WinHttpAutoProxySvc"]
                self.append_text(self.local_posture_text, "🧩 Servicios Windows:")
                for svc in services:
                    out, err, _ = self.run_command_capture(["sc", "query", svc])
                    self.append_text(self.local_posture_text, f"[{svc}]")
                    self.append_text(self.local_posture_text, out if out else err)
                    self.append_text(self.local_posture_text, "")
            else:
                commands = [
                    ("IP A", ["ip", "a"]),
                    ("IP R", ["ip", "r"]),
                    ("ARP / NEIGH", ["ip", "neigh"]),
                    ("RESOLVECTL", ["resolvectl", "status"]),
                ]
                # Proxy env
                proxy_env = {k: v for k, v in os.environ.items() if "proxy" in k.lower()}
                if proxy_env:
                    self.append_text(self.local_posture_text, "🧭 Proxy (env):")
                    for k, v in proxy_env.items():
                        self.append_text(self.local_posture_text, f"{k}={v}")
                    self.append_text(self.local_posture_text, "")

            for title, cmd in commands:
                self.append_text(self.local_posture_text, "=" * 80)
                self.append_text(self.local_posture_text, title)
                self.append_text(self.local_posture_text, "=" * 80)
                out, err, _ = self.run_command_capture(cmd, timeout=25)
                if out:
                    self.append_text(self.local_posture_text, out)
                if err:
                    self.append_text(self.local_posture_text, f"⚠️ {err}")
                self.append_text(self.local_posture_text, "")

            self.append_text(self.local_posture_text, "=" * 80)
            self.append_text(self.local_posture_text, "Fin de postura local")
            self.append_text(self.local_posture_text, "=" * 80)
            self.last_local_posture = self.local_posture_text.get('1.0', 'end-1c')
            self.update_status("Postura local completada")
        except Exception as e:
            self.append_text(self.local_posture_text, f"❌ Error: {str(e)}")
            self.update_status("Error en postura local")
        
    # ==================== ESCANEO DE PUERTOS ====================
    
    def on_port_preset_change(self, event):
        """Manejar cambio en preset de puertos"""
        preset = self.port_preset.get()
        if 'Personalizado' in preset:
            self.custom_ports_entry.config(state='normal')
        else:
            self.custom_ports_entry.config(state='disabled')

    # ==================== PRO SCAN (Scapy + Nmap) ====================

    def start_arp_scan(self):
        target = self.pro_target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un target/CIDR")
            return
        if not HAS_SCAPY:
            err = f" (Error: {SCAPY_IMPORT_ERROR})" if SCAPY_IMPORT_ERROR else ""
            self.append_text(self.pro_scan_text, f"❌ Scapy no disponible.{err}")
            return
        self.clear_text(self.pro_scan_text)
        thread = threading.Thread(target=self.run_arp_scan, args=(target,))
        thread.daemon = True
        thread.start()

    def run_arp_scan(self, target):
        try:
            self.update_status("Ejecutando ARP scan...")
            if HAS_SCAPY:
                scapy_conf.verb = 0
            self.append_text(self.pro_scan_text, "=" * 80)
            self.append_text(self.pro_scan_text, f"ARP SCAN: {target}")
            self.append_text(self.pro_scan_text, "=" * 80 + "\n")

            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
            ans, _ = srp(packet, timeout=2, inter=0.05, verbose=False)

            if not ans:
                self.append_text(self.pro_scan_text, "No se encontraron hosts (ARP).")
            else:
                for _, rcv in ans:
                    ip = rcv.psrc
                    mac = rcv.hwsrc
                    vendor = self._vendor_from_mac(mac)
                    self.append_text(self.pro_scan_text, f"{ip:15} | {mac} | {vendor}")

            self.append_text(self.pro_scan_text, "\n" + "=" * 80)
            self.update_status("ARP scan completado")
        except Exception as e:
            self.append_text(self.pro_scan_text, f"❌ Error ARP scan: {e}")
            self.update_status("Error en ARP scan")

    def start_service_detect(self):
        target = self.pro_target_entry.get().strip()
        ports = self.pro_ports_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un target")
            return
        self.clear_text(self.pro_scan_text)
        thread = threading.Thread(target=self.run_service_detect, args=(target, ports))
        thread.daemon = True
        thread.start()

    def start_vuln_scan(self):
        target = self.pro_target_entry.get().strip()
        ports = self.pro_ports_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un target")
            return
        ok = messagebox.askyesno("Advertencia", "El escaneo de vulnerabilidades puede tardar.\n¿Continuar?")
        if not ok:
            return
        self.clear_text(self.pro_scan_text)
        thread = threading.Thread(target=self.run_vuln_scan, args=(target, ports))
        thread.daemon = True
        thread.start()

    def start_os_detect(self):
        target = self.pro_target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un target")
            return
        self.clear_text(self.pro_scan_text)
        thread = threading.Thread(target=self.run_os_detect, args=(target,))
        thread.daemon = True
        thread.start()

    def stop_pro_scan(self):
        self.stop_pro_scan_flag = True
        self.update_status("Deteniendo PRO SCAN...")

    def _normalize_ports(self, ports):
        ports = (ports or "").strip()
        return ports if ports else "1-1000"

    def _is_network_target(self, target):
        if "/" in target:
            try:
                ipaddress.ip_network(target, strict=False)
                return True
            except Exception:
                pass
        if "*" in target:
            return True
        if re.search(r"\d+\.\d+\.\d+\.\d+\s*-\s*\d+\.\d+\.\d+\.\d+", target):
            return True
        if re.search(r"\d+\.\d+\.\d+\.\d+\s*-\s*\d+", target):
            return True
        return False

    def _discover_nmap_hosts(self, nm, target):
        """Host discovery rápido para rangos/redes"""
        try:
            args = "-n -sn --max-retries 1 --host-timeout 10s"
            nm.scan(hosts=target, arguments=args)
            return [h for h in nm.all_hosts() if nm[h].state() == "up"]
        except Exception as e:
            self.append_text(self.pro_scan_text, f"❌ Error discovery: {e}")
            return []

    def _ensure_nmap(self):
        if not HAS_NMAP:
            err = f" (Error: {NMAP_IMPORT_ERROR})" if NMAP_IMPORT_ERROR else ""
            return None, f"python-nmap no disponible.{err}"
        try:
            nmap_path = self._find_nmap_binary()
            if not nmap_path:
                return None, "Nmap binary no encontrado en PATH. Indica la ruta a nmap.exe."
            try:
                nm = nmap.PortScanner(nmap_search_path=[nmap_path])
            except TypeError:
                # compat antigua
                nm = nmap.PortScanner()
            return nm, None
        except Exception as e:
            return None, f"Error inicializando Nmap: {e}"

    def _find_nmap_binary(self):
        """Resolver nmap.exe desde UI, PATH o rutas comunes"""
        try:
            path = self.pro_nmap_path_entry.get().strip()
        except Exception:
            path = ""
        if path and os.path.isfile(path):
            return path

        found = shutil.which("nmap")
        if found:
            return found

        candidates = [
            r"C:\Program Files\Nmap\nmap.exe",
            r"C:\Program Files (x86)\Nmap\nmap.exe",
        ]
        for c in candidates:
            if os.path.isfile(c):
                try:
                    self.pro_nmap_path_entry.delete(0, 'end')
                    self.pro_nmap_path_entry.insert(0, c)
                except Exception:
                    pass
                return c
        return None

    def select_nmap_path(self):
        """Seleccionar ruta a nmap.exe"""
        path = filedialog.askopenfilename(
            title="Seleccionar nmap.exe",
            filetypes=[("nmap.exe", "nmap.exe"), ("Ejecutables", "*.exe"), ("Todos", "*.*")]
        )
        if not path:
            return
        self.pro_nmap_path_entry.delete(0, 'end')
        self.pro_nmap_path_entry.insert(0, path)

    def run_service_detect(self, target, ports):
        nm, err = self._ensure_nmap()
        if err:
            self.append_text(self.pro_scan_text, f"❌ {err}")
            return
        self.stop_pro_scan_flag = False
        ports = self._normalize_ports(ports)
        args = "-sV --version-light" if self.pro_version_var.get() else "-sT"
        if self.pro_os_var.get():
            args += " -O --osscan-guess"
        safe_args = " -n -T4 --max-retries 1 --host-timeout 45s"
        try:
            self.update_status("Ejecutando Service Detection...")
            self.append_text(self.pro_scan_text, "=" * 80)
            self.append_text(self.pro_scan_text, f"SERVICE DETECTION: {target} ({ports})")
            self.append_text(self.pro_scan_text, f"Args: {args}{safe_args}")
            self.append_text(self.pro_scan_text, "=" * 80 + "\n")

            if self._is_network_target(target):
                self.append_text(self.pro_scan_text, "Detectado rango/red. Descubriendo hosts primero...\n")
                hosts = self._discover_nmap_hosts(nm, target)
                if not hosts:
                    self.append_text(self.pro_scan_text, "No se encontraron hosts activos en discovery.")
                else:
                    self.append_text(self.pro_scan_text, f"Hosts activos: {len(hosts)}\n")
                    for i, host in enumerate(hosts, start=1):
                        if self.stop_pro_scan_flag:
                            self.append_text(self.pro_scan_text, "\n⏹ Detenido por el usuario.")
                            break
                        self.update_status(f"Service Detect {i}/{len(hosts)}: {host}")
                        nm.scan(hosts=host, ports=ports, arguments=f"{args} -Pn{safe_args}")
                        self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                        for proto in nm[host].all_protocols():
                            self.append_text(self.pro_scan_text, f" Protocol: {proto}")
                            for port in sorted(nm[host][proto].keys()):
                                svc = nm[host][proto][port]
                                name = svc.get("name", "")
                                product = svc.get("product", "")
                                version = svc.get("version", "")
                                extra = svc.get("extrainfo", "")
                                state = svc.get("state", "")
                                line = f"  {port}/{proto} {state} {name} {product} {version} {extra}".strip()
                                self.append_text(self.pro_scan_text, line)
            else:
                nm.scan(hosts=target, ports=ports, arguments=f"{args}{safe_args}")
                for host in nm.all_hosts():
                    self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                    for proto in nm[host].all_protocols():
                        self.append_text(self.pro_scan_text, f" Protocol: {proto}")
                        for port in sorted(nm[host][proto].keys()):
                            svc = nm[host][proto][port]
                            name = svc.get("name", "")
                            product = svc.get("product", "")
                            version = svc.get("version", "")
                            extra = svc.get("extrainfo", "")
                            state = svc.get("state", "")
                            line = f"  {port}/{proto} {state} {name} {product} {version} {extra}".strip()
                            self.append_text(self.pro_scan_text, line)
            self.append_text(self.pro_scan_text, "\n" + "=" * 80)
            self.update_status("Service Detection completado")
        except Exception as e:
            self.append_text(self.pro_scan_text, f"❌ Error Service Detect: {e}")
            self.update_status("Error en Service Detect")

    def run_vuln_scan(self, target, ports):
        nm, err = self._ensure_nmap()
        if err:
            self.append_text(self.pro_scan_text, f"❌ {err}")
            return
        self.stop_pro_scan_flag = False
        ports = self._normalize_ports(ports)
        args = "-sV --version-light --script vuln"
        safe_args = " -n -T3 --max-retries 1 --host-timeout 60s"
        try:
            self.update_status("Ejecutando Vulnerability Scan...")
            self.append_text(self.pro_scan_text, "=" * 80)
            self.append_text(self.pro_scan_text, f"VULN SCAN: {target} ({ports})")
            self.append_text(self.pro_scan_text, f"Args: {args}{safe_args}")
            self.append_text(self.pro_scan_text, "=" * 80 + "\n")

            if self._is_network_target(target):
                self.append_text(self.pro_scan_text, "Detectado rango/red. Descubriendo hosts primero...\n")
                hosts = self._discover_nmap_hosts(nm, target)
                if not hosts:
                    self.append_text(self.pro_scan_text, "No se encontraron hosts activos en discovery.")
                else:
                    self.append_text(self.pro_scan_text, f"Hosts activos: {len(hosts)}\n")
                    for i, host in enumerate(hosts, start=1):
                        if self.stop_pro_scan_flag:
                            self.append_text(self.pro_scan_text, "\n⏹ Detenido por el usuario.")
                            break
                        self.update_status(f"Vuln Scan {i}/{len(hosts)}: {host}")
                        nm.scan(hosts=host, ports=ports, arguments=f"{args} -Pn{safe_args}")
                        self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                        for proto in nm[host].all_protocols():
                            for port in sorted(nm[host][proto].keys()):
                                svc = nm[host][proto][port]
                                script = svc.get("script", {})
                                if script:
                                    self.append_text(self.pro_scan_text, f"  {port}/{proto} {svc.get('name','')}")
                                    for k, v in script.items():
                                        self.append_text(self.pro_scan_text, f"    - {k}: {v}")
            else:
                nm.scan(hosts=target, ports=ports, arguments=f"{args}{safe_args}")
                for host in nm.all_hosts():
                    self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                    for proto in nm[host].all_protocols():
                        for port in sorted(nm[host][proto].keys()):
                            svc = nm[host][proto][port]
                            script = svc.get("script", {})
                            if script:
                                self.append_text(self.pro_scan_text, f"  {port}/{proto} {svc.get('name','')}")
                                for k, v in script.items():
                                    self.append_text(self.pro_scan_text, f"    - {k}: {v}")
            self.append_text(self.pro_scan_text, "\n" + "=" * 80)
            self.update_status("Vuln Scan completado")
        except Exception as e:
            self.append_text(self.pro_scan_text, f"❌ Error Vuln Scan: {e}")
            self.update_status("Error en Vuln Scan")

    def run_os_detect(self, target):
        nm, err = self._ensure_nmap()
        if err:
            self.append_text(self.pro_scan_text, f"❌ {err}")
            return
        self.stop_pro_scan_flag = False
        args = "-O --osscan-guess"
        safe_args = " -n -T3 --max-retries 1 --host-timeout 60s"
        try:
            self.update_status("Ejecutando OS Detection...")
            self.append_text(self.pro_scan_text, "=" * 80)
            self.append_text(self.pro_scan_text, f"OS DETECTION: {target}")
            self.append_text(self.pro_scan_text, f"Args: {args}{safe_args}")
            self.append_text(self.pro_scan_text, "=" * 80 + "\n")

            if self._is_network_target(target):
                self.append_text(self.pro_scan_text, "Detectado rango/red. Descubriendo hosts primero...\n")
                hosts = self._discover_nmap_hosts(nm, target)
                if not hosts:
                    self.append_text(self.pro_scan_text, "No se encontraron hosts activos en discovery.")
                else:
                    self.append_text(self.pro_scan_text, f"Hosts activos: {len(hosts)}\n")
                    for i, host in enumerate(hosts, start=1):
                        if self.stop_pro_scan_flag:
                            self.append_text(self.pro_scan_text, "\n⏹ Detenido por el usuario.")
                            break
                        self.update_status(f"OS Detect {i}/{len(hosts)}: {host}")
                        nm.scan(hosts=host, arguments=f"{args} -Pn{safe_args}")
                        self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                        if "osmatch" in nm[host]:
                            for match in nm[host]["osmatch"]:
                                self.append_text(self.pro_scan_text, f"  - {match['name']} ({match['accuracy']}%)")
                        else:
                            self.append_text(self.pro_scan_text, "  No OS match")
            else:
                nm.scan(hosts=target, arguments=f"{args}{safe_args}")
                for host in nm.all_hosts():
                    self.append_text(self.pro_scan_text, f"\nHost: {host} ({nm[host].state()})")
                    if "osmatch" in nm[host]:
                        for match in nm[host]["osmatch"]:
                            self.append_text(self.pro_scan_text, f"  - {match['name']} ({match['accuracy']}%)")
                    else:
                        self.append_text(self.pro_scan_text, "  No OS match")
            self.append_text(self.pro_scan_text, "\n" + "=" * 80)
            self.update_status("OS Detection completado")
        except Exception as e:
            self.append_text(self.pro_scan_text, f"❌ Error OS Detect: {e}")
            self.update_status("Error en OS Detect")

    def on_corp_profile_select(self, event):
        """Aplicar perfil corporativo"""
        profile = self.corp_profile_cb.get()
        ports = self.corp_profiles.get(profile)
        if not ports:
            return
        self.port_preset.set('Rango Personalizado')
        self.custom_ports_entry.config(state='normal')
        self.custom_ports_entry.delete(0, 'end')
        self.custom_ports_entry.insert(0, ",".join(str(p) for p in ports))

    def load_port_profile(self):
        """Cargar perfil de puertos desde JSON"""
        path = filedialog.askopenfilename(
            title="Cargar perfil de puertos",
            filetypes=[("JSON", "*.json"), ("Todos", "*.*")]
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            ports = data.get("ports") or data.get("puertos")
            if not ports:
                raise ValueError("JSON inválido: falta 'ports'")
            if isinstance(ports, str):
                ports = self.parse_ports_input(ports)
            self.port_preset.set('Rango Personalizado')
            self.custom_ports_entry.config(state='normal')
            self.custom_ports_entry.delete(0, 'end')
            self.custom_ports_entry.insert(0, ",".join(str(p) for p in ports))
            messagebox.showinfo("Perfil cargado", f"Perfil aplicado desde: {path}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo cargar perfil: {e}")

    def save_port_profile(self):
        """Guardar perfil de puertos a JSON"""
        if 'Personalizado' not in self.port_preset.get():
            messagebox.showwarning("Aviso", "Selecciona 'Rango Personalizado' para guardar perfil.")
            return
        name = simpledialog.askstring("Guardar perfil", "Nombre del perfil:")
        if not name:
            return
        try:
            ports = self.parse_ports_input(self.custom_ports_entry.get().strip())
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return
        data = {
            "name": name,
            "ports": ports,
            "created_at": datetime.now().isoformat(timespec="seconds")
        }
        path = filedialog.asksaveasfilename(
            title="Guardar perfil de puertos",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("Todos", "*.*")]
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            messagebox.showinfo("Perfil guardado", f"Perfil guardado en: {path}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo guardar perfil: {e}")
            
    def start_port_scan(self):
        """Iniciar escaneo de puertos"""
        target = self.port_target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un host objetivo")
            return
            
        self.stop_scan = False
        self.clear_text(self.port_scan_text)
        thread = threading.Thread(target=self.scan_ports, args=(target,))
        thread.daemon = True
        thread.start()
        
    def stop_port_scan(self):
        """Detener escaneo de puertos"""
        self.stop_scan = True
        self.update_status("Deteniendo escaneo de puertos...")
        
    def get_ports_to_scan(self):
        """Obtener lista de puertos según preset"""
        preset = self.port_preset.get()
        max_ports = 2000
        
        port_lists = {
            'Puertos Comunes (Top 100)': list(range(1, 101)) + [110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 8080, 8443],
            'Servicios Web (80, 443, 8080...)': [80, 443, 8000, 8008, 8080, 8443, 8888, 3000, 5000, 9000],
            'Servicios de Correo': [25, 110, 143, 465, 587, 993, 995, 2525],
            'Bases de Datos': [1433, 1521, 3306, 5432, 27017, 6379, 9200, 9300],
            'Acceso Remoto (SSH, RDP, VNC)': [22, 23, 3389, 5900, 5901, 5902]
        }
        
        if 'Personalizado' in preset:
            custom = self.custom_ports_entry.get().strip()
            try:
                ports = self.parse_ports_input(custom)
            except ValueError as e:
                messagebox.showerror("Error", str(e))
                return []
            if len(ports) > max_ports:
                messagebox.showerror("Error", f"El rango supera el máximo permitido ({max_ports} puertos).")
                return []
            return ports
        else:
            ports = sorted(set(port_lists.get(preset, [])))
            if len(ports) > max_ports:
                messagebox.showerror("Error", f"El rango supera el máximo permitido ({max_ports} puertos).")
                return []
            return ports
            
    def scan_ports(self, target):
        """Escanear puertos de un host"""
        try:
            # Resolver hostname
            try:
                ip = socket.gethostbyname(target)
            except:
                self.append_text(self.port_scan_text, f"❌ No se pudo resolver: {target}")
                return
                
            ports = self.get_ports_to_scan()
            
            self.update_status(f"Escaneando {len(ports)} puertos en {target}...")
            self.append_text(self.port_scan_text, "=" * 80)
            self.append_text(self.port_scan_text, f"ESCANEO DE PUERTOS")
            self.append_text(self.port_scan_text, f"Objetivo: {target} ({ip})")
            self.append_text(self.port_scan_text, f"Puertos: {len(ports)}")
            self.append_text(self.port_scan_text, f"Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            self.append_text(self.port_scan_text, "=" * 80 + "\n")
            
            open_ports = []
            
            for i, port in enumerate(ports):
                if self.stop_scan:
                    self.append_text(self.port_scan_text, "\n⚠️ Escaneo detenido")
                    break
                    
                # Actualizar progreso
                if i % 10 == 0:
                    progress = (i / len(ports)) * 100
                    self.update_status(f"Escaneando... {i}/{len(ports)} ({progress:.1f}%)")
                
                # Intentar conexión TCP
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    service = self.get_service_name(port)
                    open_ports.append((port, service))
                    self.append_text(self.port_scan_text, 
                                   f"✓ Puerto {port:5} ABIERTO  | {service}")
                if self.scan_throttle:
                    time.sleep(self.scan_throttle)
            
            self.append_text(self.port_scan_text, "\n" + "=" * 80)
            self.append_text(self.port_scan_text, f"✓ Escaneo completado")
            self.append_text(self.port_scan_text, f"📊 Puertos abiertos: {len(open_ports)}/{len(ports)}")
            self.append_text(self.port_scan_text, f"⏱️  Finalizado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            
            if open_ports:
                self.append_text(self.port_scan_text, "\n⚠️ ADVERTENCIA DE SEGURIDAD:")
                self.append_text(self.port_scan_text, "• Verifica que estos servicios sean necesarios")
                self.append_text(self.port_scan_text, "• Asegúrate de que estén actualizados")
                self.append_text(self.port_scan_text, "• Considera usar un firewall")
            
            self.append_text(self.port_scan_text, "=" * 80)
            
            self.update_status(f"Escaneo completado: {len(open_ports)} puertos abiertos")
            
        except Exception as e:
            self.append_text(self.port_scan_text, f"\n❌ Error: {str(e)}")
            self.update_status("Error en escaneo de puertos")
            
    def get_service_name(self, port):
        """Obtener nombre del servicio por puerto"""
        services = {
            20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
            445: 'SMB', 465: 'SMTPS', 587: 'SMTP-MSA', 993: 'IMAPS',
            995: 'POP3S', 1433: 'MSSQL', 1521: 'Oracle', 3306: 'MySQL',
            3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
            8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 27017: 'MongoDB'
        }
        return services.get(port, 'Unknown')
        
    # ==================== PING Y TRACEROUTE ====================
    
    def execute_ping(self):
        """Ejecutar ping"""
        target = self.ping_target_entry.get().strip()
        count = int(self.ping_count.get())
        
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
            
        self.clear_text(self.ping_text)
        thread = threading.Thread(target=self.run_ping, args=(target, count))
        thread.daemon = True
        thread.start()
        
    def run_ping(self, target, count):
        """Ejecutar comando ping"""
        try:
            self.update_status(f"Haciendo ping a {target}...")
            
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            command = ['ping', param, str(count), target]
            
            process = subprocess.Popen(command,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,
                                     text=True,
                                     bufsize=1,
                                     **self._subprocess_kwargs())
            
            for line in process.stdout:
                self.append_text(self.ping_text, line.strip())
                
            process.wait()
            self.update_status("Ping completado")
            
        except Exception as e:
            self.append_text(self.ping_text, f"❌ Error: {str(e)}")
            self.update_status("Error en ping")
            
    def execute_traceroute(self):
        """Ejecutar traceroute"""
        target = self.ping_target_entry.get().strip()
        
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
            
        self.clear_text(self.ping_text)
        thread = threading.Thread(target=self.run_traceroute, args=(target,))
        thread.daemon = True
        thread.start()
        
    def run_traceroute(self, target):
        """Ejecutar comando traceroute"""
        try:
            self.update_status(f"Trazando ruta a {target}...")
            
            command = ['tracert' if platform.system().lower() == 'windows' else 'traceroute', target]
            
            process = subprocess.Popen(command,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,
                                     text=True,
                                     bufsize=1,
                                     **self._subprocess_kwargs())
            
            for line in process.stdout:
                self.append_text(self.ping_text, line.strip())
                
            process.wait()
            self.update_status("Traceroute completado")
            
        except Exception as e:
            self.append_text(self.ping_text, f"❌ Error: {str(e)}")
            self.update_status("Error en traceroute")
            
    def execute_continuous_ping(self):
        """Ejecutar ping continuo"""
        target = self.ping_target_entry.get().strip()
        
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
            
        self.clear_text(self.ping_text)
        self.append_text(self.ping_text, "⚠️ Ping continuo iniciado. Cierra la aplicación para detener.\n")
        thread = threading.Thread(target=self.run_continuous_ping, args=(target,))
        thread.daemon = True
        thread.start()
        
    def run_continuous_ping(self, target):
        """Ping continuo"""
        try:
            self.update_status(f"Ping continuo a {target}...")
            
            param = '-t' if platform.system().lower() == 'windows' else ''
            command = ['ping', param, target] if param else ['ping', target]
            
            process = subprocess.Popen(command,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,
                                     text=True,
                                     bufsize=1,
                                     **self._subprocess_kwargs())
            
            for line in process.stdout:
                self.append_text(self.ping_text, line.strip())
                
        except Exception as e:
            self.append_text(self.ping_text, f"❌ Error: {str(e)}")

    # ==================== TRACE PRO ====================

    def run_mtr_or_pathping(self):
        """MTR / Pathping"""
        target = self.adv_trace_target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.adv_trace_text)
        thread = threading.Thread(target=self._run_mtr_or_pathping, args=(target,))
        thread.daemon = True
        thread.start()

    def _run_mtr_or_pathping(self, target):
        self.update_status("Ejecutando MTR/Pathping...")
        self.append_text(self.adv_trace_text, "=" * 80)
        self.append_text(self.adv_trace_text, f"MTR/PATHPING: {target}")
        self.append_text(self.adv_trace_text, "=" * 80)
        if platform.system().lower() == 'windows':
            cmd = ["pathping", "-n", target]
        else:
            if shutil.which("mtr"):
                cmd = ["mtr", "-rw", "-c", "10", target]
            else:
                cmd = ["traceroute", target]
        self.run_command_stream(cmd, self.adv_trace_text)
        self.update_status("MTR/Pathping completado")

    def run_path_mtu_test(self):
        """Prueba Path MTU"""
        target = self.adv_trace_target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.adv_trace_text)
        thread = threading.Thread(target=self._run_path_mtu_test, args=(target,))
        thread.daemon = True
        thread.start()

    def _run_path_mtu_test(self, target):
        self.update_status("Ejecutando Path MTU...")
        max_payload = 1472
        low = 0
        high = max_payload
        best = None
        self.append_text(self.adv_trace_text, "=" * 80)
        self.append_text(self.adv_trace_text, f"PATH MTU TEST: {target}")
        self.append_text(self.adv_trace_text, "=" * 80 + "\n")
        while low <= high:
            mid = (low + high) // 2
            ok = self._ping_with_df(target, mid)
            self.append_text(self.adv_trace_text, f"Probar payload {mid} -> {'OK' if ok else 'FRAG'}")
            if ok:
                best = mid
                low = mid + 1
            else:
                high = mid - 1
        if best is not None:
            mtu = best + 28
            self.append_text(self.adv_trace_text, f"\n✅ MTU aproximado: {mtu} (payload {best})")
        else:
            self.append_text(self.adv_trace_text, "\n❌ No se pudo determinar MTU")
        self.append_text(self.adv_trace_text, "=" * 80)
        self.update_status("Path MTU completado")

    def _ping_with_df(self, target, payload_size):
        """Ping con DF para MTU"""
        try:
            if platform.system().lower() == 'windows':
                cmd = ["ping", "-n", "1", "-f", "-l", str(payload_size), target]
            else:
                cmd = ["ping", "-c", "1", "-M", "do", "-s", str(payload_size), target]
            out, err, code = self.run_command_capture(cmd, timeout=5)
            data = (out + "\n" + err).lower()
            if "fragment" in data or "frag" in data:
                return False
            return code == 0
        except Exception:
            return False

    def run_tcp_traceroute(self):
        """TCP traceroute"""
        target = self.adv_trace_target_entry.get().strip()
        port = self.adv_trace_port_entry.get().strip() or "443"
        if not target:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.adv_trace_text)
        thread = threading.Thread(target=self._run_tcp_traceroute, args=(target, port))
        thread.daemon = True
        thread.start()

    def _run_tcp_traceroute(self, target, port):
        self.update_status("Ejecutando TCP traceroute...")
        self.append_text(self.adv_trace_text, "=" * 80)
        self.append_text(self.adv_trace_text, f"TCP TRACEROUTE: {target}:{port}")
        self.append_text(self.adv_trace_text, "=" * 80)
        if platform.system().lower() == 'windows':
            if shutil.which("tracetcp"):
                cmd = ["tracetcp", target, str(port)]
                self.run_command_stream(cmd, self.adv_trace_text)
            else:
                self.append_text(self.adv_trace_text, "⚠️ tracetcp no encontrado. Instala tracetcp para TCP traceroute.")
                self.append_text(self.adv_trace_text, "Usando tracert (ICMP) como fallback.")
                self.run_command_stream(["tracert", target], self.adv_trace_text)
        else:
            if shutil.which("traceroute"):
                cmd = ["traceroute", "-T", "-p", str(port), target]
                self.run_command_stream(cmd, self.adv_trace_text)
            else:
                self.append_text(self.adv_trace_text, "⚠️ traceroute no disponible.")
        self.update_status("TCP traceroute completado")
            
    # ==================== DNS LOOKUP ====================
    
    def perform_dns_lookup(self):
        """Realizar consulta DNS"""
        if not HAS_DNS:
            messagebox.showerror("Error", "Módulo dnspython no instalado.\nInstala con: pip install dnspython")
            return
            
        domain = self.dns_domain_entry.get().strip()
        record_type = self.dns_record_type.get()
        
        if not domain:
            messagebox.showerror("Error", "Ingresa un dominio")
            return
            
        self.clear_text(self.dns_text)
        thread = threading.Thread(target=self.run_dns_lookup, args=(domain, record_type))
        thread.daemon = True
        thread.start()
        
    def run_dns_lookup(self, domain, record_type):
        """Ejecutar consulta DNS"""
        try:
            self.update_status(f"Consultando DNS para {domain}...")
            
            self.append_text(self.dns_text, "=" * 80)
            self.append_text(self.dns_text, f"CONSULTA DNS: {domain}")
            self.append_text(self.dns_text, f"Tipo de registro: {record_type}")
            self.append_text(self.dns_text, "=" * 80 + "\n")
            
            resolver = dns.resolver.Resolver()
            
            record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'] if record_type == 'TODOS' else [record_type]
            
            for rtype in record_types:
                try:
                    self.append_text(self.dns_text, f"\n📡 Registros {rtype}:")
                    answers = resolver.resolve(domain, rtype)
                    
                    for rdata in answers:
                        if rtype == 'MX':
                            self.append_text(self.dns_text, f"  • {rdata.exchange} (Prioridad: {rdata.preference})")
                        else:
                            self.append_text(self.dns_text, f"  • {rdata}")
                            
                except dns.resolver.NoAnswer:
                    self.append_text(self.dns_text, "  (No hay registros)")
                except dns.resolver.NXDOMAIN:
                    self.append_text(self.dns_text, "  ❌ Dominio no existe")
                except Exception as e:
                    self.append_text(self.dns_text, f"  ❌ Error: {str(e)}")
            
            self.append_text(self.dns_text, "\n" + "=" * 80)
            self.update_status("Consulta DNS completada")
            
        except Exception as e:
            self.append_text(self.dns_text, f"❌ Error: {str(e)}")
            self.update_status("Error en consulta DNS")
            
    def perform_reverse_dns(self):
        """Realizar DNS reverso"""
        domain = self.dns_domain_entry.get().strip()
        
        if not domain:
            messagebox.showerror("Error", "Ingresa una IP")
            return
            
        self.clear_text(self.dns_text)
        thread = threading.Thread(target=self.run_reverse_dns, args=(domain,))
        thread.daemon = True
        thread.start()
        
    def run_reverse_dns(self, ip):
        """Ejecutar DNS reverso"""
        try:
            self.update_status(f"Consultando DNS reverso para {ip}...")
            
            self.append_text(self.dns_text, "=" * 80)
            self.append_text(self.dns_text, f"DNS REVERSO: {ip}")
            self.append_text(self.dns_text, "=" * 80 + "\n")
            
            hostname, aliaslist, ipaddrlist = socket.gethostbyaddr(ip)
            
            self.append_text(self.dns_text, f"Hostname: {hostname}")
            if aliaslist:
                self.append_text(self.dns_text, f"Aliases: {', '.join(aliaslist)}")
            if ipaddrlist:
                self.append_text(self.dns_text, f"IPs: {', '.join(ipaddrlist)}")
                
            self.append_text(self.dns_text, "\n" + "=" * 80)
            self.update_status("DNS reverso completado")
            
        except Exception as e:
            self.append_text(self.dns_text, f"❌ Error: {str(e)}")
            self.update_status("Error en DNS reverso")

    # ==================== DNS PRO ====================

    def compare_dns_resolvers(self):
        """Comparar resolvers internos vs externos"""
        if not HAS_DNS:
            messagebox.showerror("Error", "Módulo dnspython no instalado.\nInstala con: pip install dnspython")
            return
        domain = self.dns_pro_domain_entry.get().strip()
        if not domain:
            messagebox.showerror("Error", "Ingresa un dominio")
            return
        self.clear_text(self.dns_pro_text)
        thread = threading.Thread(target=self._compare_dns_resolvers, args=(domain,))
        thread.daemon = True
        thread.start()

    def _compare_dns_resolvers(self, domain):
        self.update_status("Comparando resolvers...")
        resolvers = []
        if self.dns_resolver_system.get():
            resolvers.append(("Local", None))
        if self.dns_resolver_cf.get():
            resolvers.append(("1.1.1.1", "1.1.1.1"))
        if self.dns_resolver_google.get():
            resolvers.append(("8.8.8.8", "8.8.8.8"))

        self.append_text(self.dns_pro_text, "=" * 80)
        self.append_text(self.dns_pro_text, f"DNS PRO - Comparador: {domain}")
        self.append_text(self.dns_pro_text, "=" * 80 + "\n")

        results_a = {}
        for name, ns in resolvers:
            try:
                resolver = dns.resolver.Resolver()
                if ns:
                    resolver.nameservers = [ns]
                start = time.perf_counter()
                ans = resolver.resolve(domain, "A")
                elapsed = (time.perf_counter() - start) * 1000
                vals = [str(r) for r in ans]
                results_a[name] = set(vals)
                self.append_text(self.dns_pro_text, f"[{name}] A -> {', '.join(vals)} ({elapsed:.1f} ms)")
            except Exception as e:
                self.append_text(self.dns_pro_text, f"[{name}] ❌ Error: {e}")

        # Split-horizon
        if "Local" in results_a:
            for name, _ in resolvers:
                if name == "Local":
                    continue
                if name in results_a and results_a["Local"] != results_a[name]:
                    self.append_text(self.dns_pro_text, f"\n⚠️ Split-horizon detectado: Local != {name}")
        self.append_text(self.dns_pro_text, "\n" + "=" * 80)
        self.update_status("Comparación DNS completada")

    def validate_dns_records(self):
        """Validar registros corporativos (MX/SPF/DMARC/DKIM/SRV)"""
        if not HAS_DNS:
            messagebox.showerror("Error", "Módulo dnspython no instalado.\nInstala con: pip install dnspython")
            return
        domain = self.dns_pro_domain_entry.get().strip()
        if not domain:
            messagebox.showerror("Error", "Ingresa un dominio")
            return
        self.clear_text(self.dns_pro_text)
        thread = threading.Thread(target=self._validate_dns_records, args=(domain,))
        thread.daemon = True
        thread.start()

    def _validate_dns_records(self, domain):
        self.update_status("Validando registros DNS...")
        resolver = dns.resolver.Resolver()
        self.append_text(self.dns_pro_text, "=" * 80)
        self.append_text(self.dns_pro_text, f"DNS PRO - Validación: {domain}")
        self.append_text(self.dns_pro_text, "=" * 80 + "\n")

        # MX
        try:
            answers = resolver.resolve(domain, "MX")
            self.append_text(self.dns_pro_text, "MX:")
            for r in answers:
                self.append_text(self.dns_pro_text, f"  • {r.exchange} (prio {r.preference})")
        except Exception as e:
            self.append_text(self.dns_pro_text, f"MX ❌ {e}")

        # SPF (TXT)
        try:
            answers = resolver.resolve(domain, "TXT")
            spf = [b"".join(r.strings).decode(errors="ignore") for r in answers]
            spf = [s for s in spf if "v=spf1" in s.lower()]
            if spf:
                self.append_text(self.dns_pro_text, "SPF:")
                for s in spf:
                    self.append_text(self.dns_pro_text, f"  • {s}")
            else:
                self.append_text(self.dns_pro_text, "SPF ❌ No encontrado")
        except Exception as e:
            self.append_text(self.dns_pro_text, f"SPF ❌ {e}")

        # DMARC
        try:
            dmarc_domain = f"_dmarc.{domain}"
            answers = resolver.resolve(dmarc_domain, "TXT")
            dmarc = [b"".join(r.strings).decode(errors="ignore") for r in answers]
            if dmarc:
                self.append_text(self.dns_pro_text, "DMARC:")
                for s in dmarc:
                    self.append_text(self.dns_pro_text, f"  • {s}")
            else:
                self.append_text(self.dns_pro_text, "DMARC ❌ No encontrado")
        except Exception as e:
            self.append_text(self.dns_pro_text, f"DMARC ❌ {e}")

        # DKIM
        try:
            selector = self.dns_dkim_selector_entry.get().strip() or "default"
            dkim_domain = f"{selector}._domainkey.{domain}"
            answers = resolver.resolve(dkim_domain, "TXT")
            dkim = [b"".join(r.strings).decode(errors="ignore") for r in answers]
            if dkim:
                self.append_text(self.dns_pro_text, f"DKIM ({selector}):")
                for s in dkim:
                    self.append_text(self.dns_pro_text, f"  • {s}")
            else:
                self.append_text(self.dns_pro_text, f"DKIM ❌ No encontrado ({selector})")
        except Exception as e:
            self.append_text(self.dns_pro_text, f"DKIM ❌ {e}")

        # SRV
        try:
            srv_name = self.dns_srv_entry.get().strip()
            if srv_name and "." not in srv_name:
                srv_name = f"{srv_name}.{domain}"
            answers = resolver.resolve(srv_name, "SRV")
            self.append_text(self.dns_pro_text, f"SRV ({srv_name}):")
            for r in answers:
                self.append_text(self.dns_pro_text, f"  • {r.target}:{r.port} (prio {r.priority} weight {r.weight})")
        except Exception as e:
            self.append_text(self.dns_pro_text, f"SRV ❌ {e}")

        self.append_text(self.dns_pro_text, "\n" + "=" * 80)
        self.update_status("Validación DNS completada")
            
    # ==================== CALCULADORA DE SUBREDES ====================
    
    def calculate_subnet(self):
        """Calcular información de subred"""
        subnet_input = self.subnet_input.get().strip()
        
        if not subnet_input:
            messagebox.showerror("Error", "Ingresa una IP/CIDR")
            return
            
        try:
            network = ipaddress.ip_network(subnet_input, strict=False)
            
            self.clear_text(self.subnet_text)
            
            self.append_text(self.subnet_text, "=" * 80)
            self.append_text(self.subnet_text, "CALCULADORA DE SUBREDES")
            self.append_text(self.subnet_text, "=" * 80 + "\n")
            
            self.append_text(self.subnet_text, f"📊 INFORMACIÓN BÁSICA:")
            self.append_text(self.subnet_text, f"IP/CIDR:           {subnet_input}")
            self.append_text(self.subnet_text, f"Dirección de Red:  {network.network_address}")
            self.append_text(self.subnet_text, f"Broadcast:         {network.broadcast_address}")
            self.append_text(self.subnet_text, f"Máscara de Subred: {network.netmask}")
            self.append_text(self.subnet_text, f"Wildcard Mask:     {network.hostmask}")
            
            self.append_text(self.subnet_text, f"\n📈 HOSTS:")
            self.append_text(self.subnet_text, f"Primer Host:       {list(network.hosts())[0] if network.num_addresses > 2 else 'N/A'}")
            self.append_text(self.subnet_text, f"Último Host:       {list(network.hosts())[-1] if network.num_addresses > 2 else 'N/A'}")
            self.append_text(self.subnet_text, f"Total Hosts:       {network.num_addresses}")
            self.append_text(self.subnet_text, f"Hosts Usables:     {network.num_addresses - 2 if network.num_addresses > 2 else 0}")
            
            # Convertir a binario
            ip_parts = str(network.network_address).split('.')
            mask_parts = str(network.netmask).split('.')
            
            ip_binary = '.'.join([format(int(p), '08b') for p in ip_parts])
            mask_binary = '.'.join([format(int(p), '08b') for p in mask_parts])
            
            self.append_text(self.subnet_text, f"\n🔢 REPRESENTACIÓN BINARIA:")
            self.append_text(self.subnet_text, f"IP:      {ip_binary}")
            self.append_text(self.subnet_text, f"Máscara: {mask_binary}")
            
            # Clase de red
            first_octet = int(ip_parts[0])
            if 1 <= first_octet <= 126:
                ip_class = "A"
            elif 128 <= first_octet <= 191:
                ip_class = "B"
            elif 192 <= first_octet <= 223:
                ip_class = "C"
            elif 224 <= first_octet <= 239:
                ip_class = "D (Multicast)"
            else:
                ip_class = "E (Reservada)"
                
            self.append_text(self.subnet_text, f"\n📋 CLASIFICACIÓN:")
            self.append_text(self.subnet_text, f"Clase:             {ip_class}")
            self.append_text(self.subnet_text, f"IP Privada:        {'Sí' if network.is_private else 'No'}")
            self.append_text(self.subnet_text, f"IP Loopback:       {'Sí' if network.is_loopback else 'No'}")
            
            self.append_text(self.subnet_text, "\n" + "=" * 80)
            
            self.update_status("Cálculo de subred completado")
            
        except Exception as e:
            messagebox.showerror("Error", f"Error al calcular subred: {str(e)}")
            
    # ==================== WHOIS ====================
    
    def perform_whois(self):
        """Realizar consulta WHOIS"""
        if not HAS_WHOIS:
            messagebox.showwarning("Advertencia", 
                                 "Módulo python-whois no instalado.\n" +
                                 "La consulta se hará con comando del sistema.")
            thread = threading.Thread(target=self.run_whois_system)
            thread.daemon = True
            thread.start()
            return
            
        domain = self.whois_input.get().strip()
        
        if not domain:
            messagebox.showerror("Error", "Ingresa un dominio o IP")
            return
            
        self.clear_text(self.whois_text)
        thread = threading.Thread(target=self.run_whois, args=(domain,))
        thread.daemon = True
        thread.start()
        
    def run_whois(self, domain):
        """Ejecutar consulta WHOIS"""
        try:
            self.update_status(f"Consultando WHOIS para {domain}...")
            
            self.append_text(self.whois_text, "=" * 80)
            self.append_text(self.whois_text, f"INFORMACIÓN WHOIS: {domain}")
            self.append_text(self.whois_text, "=" * 80 + "\n")
            
            w = whois.whois(domain)
            
            if w.domain_name:
                self.append_text(self.whois_text, f"Dominio:      {w.domain_name if isinstance(w.domain_name, str) else w.domain_name[0]}")
            if w.registrar:
                self.append_text(self.whois_text, f"Registrar:    {w.registrar}")
            if w.creation_date:
                date = w.creation_date if isinstance(w.creation_date, datetime) else w.creation_date[0]
                self.append_text(self.whois_text, f"Creado:       {date}")
            if w.expiration_date:
                date = w.expiration_date if isinstance(w.expiration_date, datetime) else w.expiration_date[0]
                self.append_text(self.whois_text, f"Expira:       {date}")
            if w.updated_date:
                date = w.updated_date if isinstance(w.updated_date, datetime) else w.updated_date[0]
                self.append_text(self.whois_text, f"Actualizado:  {date}")
            if w.status:
                status = w.status if isinstance(w.status, str) else ', '.join(w.status)
                self.append_text(self.whois_text, f"Estado:       {status}")
            if w.name_servers:
                self.append_text(self.whois_text, f"\nName Servers:")
                for ns in w.name_servers:
                    self.append_text(self.whois_text, f"  • {ns}")
                    
            self.append_text(self.whois_text, "\n" + "=" * 80)
            self.update_status("Consulta WHOIS completada")
            
        except Exception as e:
            self.append_text(self.whois_text, f"❌ Error: {str(e)}")
            self.update_status("Error en WHOIS")
            
    def run_whois_system(self):
        """Ejecutar WHOIS con comando del sistema"""
        domain = self.whois_input.get().strip()
        
        try:
            self.update_status(f"Consultando WHOIS para {domain}...")
            
            result = subprocess.run(['whois', domain],
                                  capture_output=True,
                                  text=True,
                                  timeout=10,
                                  **self._subprocess_kwargs())
            
            self.clear_text(self.whois_text)
            self.append_text(self.whois_text, result.stdout)
            self.update_status("Consulta WHOIS completada")
            
        except Exception as e:
            self.append_text(self.whois_text, f"❌ Error: {str(e)}")

    # ==================== TLS CERT CHECKER ====================

    def check_tls_cert(self):
        """Verificar certificado TLS"""
        host = self.tls_host_entry.get().strip()
        port = self.tls_port_entry.get().strip() or "443"
        if not host:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.tls_text)
        thread = threading.Thread(target=self._check_tls_cert, args=(host, port, self.tls_text))
        thread.daemon = True
        thread.start()

    def _check_tls_cert(self, host, port, output_widget):
        try:
            self.update_status(f"Conectando TLS a {host}:{port}...")
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, int(port)), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    cipher = ssock.cipher()

            self.append_text(output_widget, "=" * 80)
            self.append_text(output_widget, f"TLS CERT CHECK: {host}:{port}")
            self.append_text(output_widget, "=" * 80 + "\n")
            self.append_text(output_widget, f"TLS Version: {tls_version}")
            self.append_text(output_widget, f"Cipher: {cipher[0]} ({cipher[1]} bits)")

            subject = cert.get("subject", ())
            issuer = cert.get("issuer", ())
            not_after = cert.get("notAfter")
            san = cert.get("subjectAltName", [])

            cn = ""
            for item in subject:
                for k, v in item:
                    if k == "commonName":
                        cn = v
            self.append_text(output_widget, f"CN: {cn}")
            self.append_text(output_widget, f"Emisor: {issuer}")
            self.append_text(output_widget, f"Vence: {not_after}")

            if not_after:
                try:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.utcnow()).days
                    self.append_text(output_widget, f"Días restantes: {days}")
                except Exception:
                    pass

            if san:
                self.append_text(output_widget, "SAN:")
                for t, v in san:
                    self.append_text(output_widget, f"  • {t}: {v}")

            self.append_text(output_widget, "\n" + "=" * 80)
            self.update_status("TLS check completado")
        except Exception as e:
            self.append_text(output_widget, f"❌ Error: {str(e)}")
            self.update_status("Error en TLS check")
            
    # ==================== UTILIDADES ====================
    
    def get_ip_info(self):
        """Obtener información de una IP"""
        if not HAS_REQUESTS:
            messagebox.showerror("Error", "Módulo requests no instalado.\nInstala con: pip install requests")
            return
            
        ip = self.ipinfo_entry.get().strip()
        
        if not ip:
            messagebox.showerror("Error", "Ingresa una IP")
            return
            
        self.clear_text(self.utilities_text)
        thread = threading.Thread(target=self.run_ip_info, args=(ip,))
        thread.daemon = True
        thread.start()
        
    def run_ip_info(self, ip):
        """Consultar información de IP"""
        try:
            self.update_status(f"Consultando información de {ip}...")
            
            response = requests.get(f"https://ipapi.co/{ip}/json/", timeout=10)
            data = response.json()
            
            self.append_text(self.utilities_text, "=" * 80)
            self.append_text(self.utilities_text, f"INFORMACIÓN DE IP: {ip}")
            self.append_text(self.utilities_text, "=" * 80 + "\n")
            
            if 'error' in data:
                self.append_text(self.utilities_text, f"❌ Error: {data.get('reason', 'Desconocido')}")
            else:
                self.append_text(self.utilities_text, f"IP:          {data.get('ip', 'N/A')}")
                self.append_text(self.utilities_text, f"Versión:     {data.get('version', 'N/A')}")
                self.append_text(self.utilities_text, f"País:        {data.get('country_name', 'N/A')} ({data.get('country_code', 'N/A')})")
                self.append_text(self.utilities_text, f"Región:      {data.get('region', 'N/A')}")
                self.append_text(self.utilities_text, f"Ciudad:      {data.get('city', 'N/A')}")
                self.append_text(self.utilities_text, f"Coordenadas: {data.get('latitude', 'N/A')}, {data.get('longitude', 'N/A')}")
                self.append_text(self.utilities_text, f"Zona Horaria:{data.get('timezone', 'N/A')}")
                self.append_text(self.utilities_text, f"ISP:         {data.get('org', 'N/A')}")
                self.append_text(self.utilities_text, f"ASN:         {data.get('asn', 'N/A')}")
                
            self.append_text(self.utilities_text, "\n" + "=" * 80)
            self.update_status("Consulta completada")
            
        except Exception as e:
            self.append_text(self.utilities_text, f"❌ Error: {str(e)}")
            self.update_status("Error en consulta")
            
    def get_my_public_ip(self):
        """Obtener IP pública"""
        if not HAS_REQUESTS:
            messagebox.showerror("Error", "Módulo requests no instalado")
            return
            
        self.clear_text(self.utilities_text)
        thread = threading.Thread(target=self.run_get_public_ip)
        thread.daemon = True
        thread.start()
        
    def run_get_public_ip(self):
        """Consultar IP pública"""
        try:
            self.update_status("Obteniendo IP pública...")
            
            response = requests.get("https://api.ipify.org?format=json", timeout=5)
            data = response.json()
            ip = data['ip']
            
            self.ipinfo_entry.delete(0, 'end')
            self.ipinfo_entry.insert(0, ip)
            
            # Obtener info automáticamente
            self.run_ip_info(ip)
            
        except Exception as e:
            self.append_text(self.utilities_text, f"❌ Error: {str(e)}")
            
    def convert_ip(self):
        """Convertir formato de IP"""
        value = self.convert_entry.get().strip()
        
        if not value:
            messagebox.showerror("Error", "Ingresa una IP o número")
            return
            
        self.clear_text(self.utilities_text)
        
        try:
            if '.' in value:
                # Es una IP
                parts = list(map(int, value.split('.')))
                decimal = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
            else:
                # Es decimal
                decimal = int(value)
                parts = [
                    (decimal >> 24) & 0xFF,
                    (decimal >> 16) & 0xFF,
                    (decimal >> 8) & 0xFF,
                    decimal & 0xFF
                ]
                
            dotted = '.'.join(map(str, parts))
            binary = '.'.join([format(p, '08b') for p in parts])
            hexa = '0x' + ''.join([format(p, '02X') for p in parts])
            octal = '.'.join(['0' + format(p, 'o') for p in parts])
            
            self.append_text(self.utilities_text, "=" * 80)
            self.append_text(self.utilities_text, "CONVERSIÓN DE IP")
            self.append_text(self.utilities_text, "=" * 80 + "\n")
            self.append_text(self.utilities_text, f"Decimal Punteada: {dotted}")
            self.append_text(self.utilities_text, f"Decimal (32-bit): {decimal}")
            self.append_text(self.utilities_text, f"Binario:          {binary}")
            self.append_text(self.utilities_text, f"Hexadecimal:      {hexa}")
            self.append_text(self.utilities_text, f"Octal:            {octal}")
            self.append_text(self.utilities_text, "=" * 80)
            
        except Exception as e:
            messagebox.showerror("Error", f"Formato inválido: {str(e)}")
            
    def lookup_mac(self):
        """Buscar fabricante por MAC"""
        mac = self.mac_entry.get().strip().upper()
        
        if not mac:
            messagebox.showerror("Error", "Ingresa una dirección MAC")
            return
            
        # Normalizar MAC
        mac_clean = re.sub(r'[:-]', '', mac)
        
        if len(mac_clean) != 12:
            messagebox.showerror("Error", "MAC inválida")
            return
            
        oui = mac_clean[:6]
        formatted = ':'.join([mac_clean[i:i+2] for i in range(0, 12, 2)])
        
        vendor = self._vendor_from_oui(oui)
        
        self.clear_text(self.utilities_text)
        self.append_text(self.utilities_text, "=" * 80)
        self.append_text(self.utilities_text, "MAC ADDRESS LOOKUP")
        self.append_text(self.utilities_text, "=" * 80 + "\n")
        self.append_text(self.utilities_text, f"MAC Address:  {formatted}")
        self.append_text(self.utilities_text, f"OUI:          {oui}")
        self.append_text(self.utilities_text, f"Fabricante:   {vendor}")
        
        # Tipo de dirección
        second_char = int(mac_clean[1], 16)
        addr_type = "Multicast" if (second_char & 1) else "Unicast"
        admin_type = "Locally Administered" if (second_char & 2) else "Globally Unique"
        
        self.append_text(self.utilities_text, f"Tipo:         {addr_type}")
        self.append_text(self.utilities_text, f"Administración: {admin_type}")
        self.append_text(self.utilities_text, "=" * 80)

    def _vendor_from_oui(self, oui):
        vendors = {
            '001A2B': 'Cisco Systems',
            '00501E': 'Intel Corporation',
            '001B63': 'Apple Inc.',
            '0050F2': 'Microsoft Corporation',
            '00E04C': 'Realtek Semiconductor',
            '001D0F': 'Dell Inc.',
            '0019B9': 'Hewlett Packard',
            '0090FE': 'Samsung Electronics',
            '0023CD': 'D-Link Corporation',
            '00146C': 'Netgear',
            '001C23': 'Motorola Mobility',
            '0050C2': 'IEEE Registration Authority'
        }
        return vendors.get(str(oui).upper(), 'Fabricante desconocido')

    def _vendor_from_mac(self, mac):
        try:
            mac_clean = re.sub(r'[:-]', '', mac).upper()
            if len(mac_clean) < 6:
                return 'Fabricante desconocido'
            return self._vendor_from_oui(mac_clean[:6])
        except Exception:
            return 'Fabricante desconocido'

    # ==================== REACHABILITY MATRIX ====================

    def run_reachability_matrix(self):
        """Ejecutar matriz de conectividad"""
        hosts = [h.strip() for h in self.matrix_hosts_text.get('1.0', 'end-1c').splitlines() if h.strip()]
        if not hosts:
            messagebox.showerror("Error", "Ingresa al menos un host")
            return
        self.clear_text(self.reachability_text)
        thread = threading.Thread(target=self._run_reachability_matrix, args=(hosts,))
        thread.daemon = True
        thread.start()

    def _run_reachability_matrix(self, hosts):
        self.update_status("Ejecutando matriz...")
        self.last_matrix_results = []
        self.append_text(self.reachability_text, "=" * 80)
        self.append_text(self.reachability_text, "MATRIZ DE CONECTIVIDAD")
        self.append_text(self.reachability_text, f"Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.append_text(self.reachability_text, "=" * 80 + "\n")

        custom_ports = []
        try:
            custom_text = self.matrix_custom_ports_entry.get().strip()
            if custom_text:
                custom_ports = self.parse_ports_input(custom_text)
        except Exception as e:
            self.append_text(self.reachability_text, f"⚠️ Custom ports inválidos: {e}")

        for host in hosts:
            self.append_text(self.reachability_text, f"\nHost: {host}")
            if self.matrix_checks["icmp"].get():
                ok, ms = self.ping_latency(host)
                self._record_matrix(host, "ICMP", ok, ms)
            if self.matrix_checks["tcp_80"].get():
                ok, ms = self.tcp_connect_test(host, 80)
                self._record_matrix(host, "TCP 80", ok, ms)
            if self.matrix_checks["tcp_443"].get():
                ok, ms = self.tcp_connect_test(host, 443)
                self._record_matrix(host, "TCP 443", ok, ms)
            if self.matrix_checks["smb"].get():
                ok, ms = self.tcp_connect_test(host, 445)
                self._record_matrix(host, "SMB 445", ok, ms)
            if self.matrix_checks["rdp"].get():
                ok, ms = self.tcp_connect_test(host, 3389)
                self._record_matrix(host, "RDP 3389", ok, ms)
            if self.matrix_checks["dns"].get():
                ok, ms = self.dns_query_test(host)
                self._record_matrix(host, "DNS Query", ok, ms)
            if self.matrix_checks["http"].get():
                ok, ms = self.http_get_test(host)
                self._record_matrix(host, "HTTP GET", ok, ms)

            for p in custom_ports:
                ok, ms = self.tcp_connect_test(host, p)
                self._record_matrix(host, f"TCP {p}", ok, ms)

        self.append_text(self.reachability_text, "\n" + "=" * 80)
        self.append_text(self.reachability_text, "Fin de matriz")
        self.append_text(self.reachability_text, "=" * 80)
        self.update_status("Matriz completada")

    def _record_matrix(self, host, test, ok, latency_ms):
        status = "OK" if ok else "FAIL"
        lat = f"{latency_ms:.1f} ms" if latency_ms is not None else "-"
        self.append_text(self.reachability_text, f"  {test:12} -> {status} ({lat})")
        self.last_matrix_results.append({
            "host": host,
            "test": test,
            "status": status,
            "latency_ms": latency_ms,
        })

    def ping_latency(self, host):
        """Ping con latencia"""
        try:
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            cmd = ['ping', param, '1', host]
            out, err, code = self.run_command_capture(cmd, timeout=5)
            data = out + "\n" + err
            match = re.search(r'tiempo[=<]\s*(\d+)\s*ms', data, re.IGNORECASE)
            if not match:
                match = re.search(r'time[=<]\s*(\d+\.?\d*)\s*ms', data, re.IGNORECASE)
            if code == 0 and match:
                return True, float(match.group(1))
            return code == 0, None
        except Exception:
            return False, None

    def tcp_connect_test(self, host, port, timeout=2):
        """Test TCP connect"""
        start = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            res = sock.connect_ex((host, int(port)))
            sock.close()
            elapsed = (time.perf_counter() - start) * 1000
            return res == 0, elapsed
        except Exception:
            return False, None

    def dns_query_test(self, host):
        """Test DNS query usando host como resolver"""
        if not HAS_DNS:
            return False, None
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [host]
            start = time.perf_counter()
            resolver.resolve("example.com", "A")
            elapsed = (time.perf_counter() - start) * 1000
            return True, elapsed
        except Exception:
            return False, None

    def http_get_test(self, host):
        """Test HTTP GET"""
        try:
            start = time.perf_counter()
            if HAS_REQUESTS:
                r = requests.get(f"http://{host}", timeout=3)
                ok = r.status_code < 500
            else:
                import urllib.request
                with urllib.request.urlopen(f"http://{host}", timeout=3) as resp:
                    ok = resp.status < 500
            elapsed = (time.perf_counter() - start) * 1000
            return ok, elapsed
        except Exception:
            return False, None

    # ==================== SNMP ====================

    def snmp_get(self, host, community, oid, port=161, timeout=2, retries=1):
        if not HAS_PYSNMP:
            return None, "pysnmp no instalado"
        if PYSNMP_API == "sync":
            iterator = getCmd(
                SnmpEngine(),
                CommunityData(community, mpModel=1),
                UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )
            errorIndication, errorStatus, errorIndex, varBinds = next(iterator)
            if errorIndication:
                return None, str(errorIndication)
            if errorStatus:
                return None, f"{errorStatus.prettyPrint()} at {errorIndex}"
            for name, val in varBinds:
                return val.prettyPrint(), None
            return None, "Sin respuesta"

        if PYSNMP_API == "async":
            async def _do():
                return await get_cmd(
                    SnmpEngine(),
                    CommunityData(community, mpModel=1),
                    UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
                    ContextData(),
                    ObjectType(ObjectIdentity(oid)),
                )
            errorIndication, errorStatus, errorIndex, varBinds = asyncio.run(_do())
            if errorIndication:
                return None, str(errorIndication)
            if errorStatus:
                return None, f"{errorStatus.prettyPrint()} at {errorIndex}"
            for name, val in varBinds:
                return val.prettyPrint(), None
            return None, "Sin respuesta"
        return None, "API pysnmp no soportada"

    def snmp_walk(self, host, community, oid, port=161, timeout=2, retries=1):
        if not HAS_PYSNMP:
            return {}, "pysnmp no instalado"
        results = {}
        if PYSNMP_API == "sync":
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(community, mpModel=1),
                UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False,
            ):
                if errorIndication:
                    return results, str(errorIndication)
                if errorStatus:
                    return results, f"{errorStatus.prettyPrint()} at {errorIndex}"
                for name, val in varBinds:
                    results[name.prettyPrint()] = val.prettyPrint()
            return results, None

        if PYSNMP_API == "async":
            async def _walk():
                async for (errorIndication, errorStatus, errorIndex, varBinds) in walk_cmd(
                    SnmpEngine(),
                    CommunityData(community, mpModel=1),
                    UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
                    ContextData(),
                    ObjectType(ObjectIdentity(oid)),
                    lexicographicMode=False,
                ):
                    if errorIndication:
                        return str(errorIndication)
                    if errorStatus:
                        return f"{errorStatus.prettyPrint()} at {errorIndex}"
                    for name, val in varBinds:
                        results[name.prettyPrint()] = val.prettyPrint()
                return None
            err = asyncio.run(_walk())
            return results, err
        return results, "API pysnmp no soportada"

    def run_snmp_quick_check(self):
        """Ejecutar SNMP quick check"""
        host = self.snmp_host_entry.get().strip()
        community = self.snmp_community_entry.get().strip() or "public"
        port = self.snmp_port_entry.get().strip() or "161"
        timeout = float(self.snmp_timeout_entry.get().strip() or "2")
        if not host:
            messagebox.showerror("Error", "Ingresa IP/Host")
            return
        self.clear_text(self.snmp_text)
        thread = threading.Thread(target=self._run_snmp_quick_check, args=(host, community, port, timeout))
        thread.daemon = True
        thread.start()

    def _run_snmp_quick_check(self, host, community, port, timeout):
        self.update_status("Consultando SNMP...")
        self.append_text(self.snmp_text, "=" * 80)
        self.append_text(self.snmp_text, f"SNMP QUICK CHECK: {host}")
        self.append_text(self.snmp_text, "=" * 80 + "\n")

        if not HAS_PYSNMP:
            err = f" (Error: {PYSNMP_IMPORT_ERROR})" if PYSNMP_IMPORT_ERROR else ""
            self.append_text(self.snmp_text, f"❌ pysnmp no disponible en este entorno.{err}")
            self.append_text(self.snmp_text, f"Python: {sys.executable}")
            self.append_text(self.snmp_text, "Instala con: python -m pip install pysnmp")
            return

        sys_descr, err = self.snmp_get(host, community, "1.3.6.1.2.1.1.1.0", port, timeout)
        sys_name, _ = self.snmp_get(host, community, "1.3.6.1.2.1.1.5.0", port, timeout)
        sys_uptime, _ = self.snmp_get(host, community, "1.3.6.1.2.1.1.3.0", port, timeout)

        if err:
            self.append_text(self.snmp_text, f"❌ Error SNMP: {err}")
            return

        self.append_text(self.snmp_text, f"sysDescr: {sys_descr}")
        self.append_text(self.snmp_text, f"sysName: {sys_name}")
        self.append_text(self.snmp_text, f"sysUpTime: {sys_uptime}")

        # Interfaces
        if_descr, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.2", port, timeout)
        if_oper, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.8", port, timeout)
        if_admin, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.7", port, timeout)
        if_in_err, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.14", port, timeout)
        if_out_err, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.20", port, timeout)
        if_speed, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.5", port, timeout)

        self.append_text(self.snmp_text, "\nInterfaces:")
        down_count = 0
        for oid, name in if_descr.items():
            idx = oid.split(".")[-1]
            oper = if_oper.get(f"1.3.6.1.2.1.2.2.1.8.{idx}", "N/A")
            admin = if_admin.get(f"1.3.6.1.2.1.2.2.1.7.{idx}", "N/A")
            inerr = if_in_err.get(f"1.3.6.1.2.1.2.2.1.14.{idx}", "0")
            outerr = if_out_err.get(f"1.3.6.1.2.1.2.2.1.20.{idx}", "0")
            speed = if_speed.get(f"1.3.6.1.2.1.2.2.1.5.{idx}", "0")
            state = "UP" if oper == "1" else "DOWN"
            if state == "DOWN":
                down_count += 1
            self.append_text(self.snmp_text, f"- {name} | admin {admin} | oper {oper} | {state} | speed {speed} | inErr {inerr} | outErr {outerr}")

        # CPU (HOST-RESOURCES)
        cpu_load, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.25.3.3.1.2", port, timeout)
        if cpu_load:
            loads = [int(v) for v in cpu_load.values() if str(v).isdigit()]
            if loads:
                avg = sum(loads) / len(loads)
                self.append_text(self.snmp_text, f"\nCPU avg: {avg:.1f}%")

        self.append_text(self.snmp_text, "\n" + "=" * 80)
        self.update_status("SNMP Quick Check completado")

    # ==================== L2 DISCOVERY ====================

    def run_l2_neighbors(self):
        """LLDP/CDP via SNMP"""
        host = self.l2_host_entry.get().strip()
        community = self.l2_community_entry.get().strip() or "public"
        port = self.l2_port_entry.get().strip() or "161"
        if not host:
            messagebox.showerror("Error", "Ingresa IP/Host")
            return
        self.clear_text(self.l2_text)
        thread = threading.Thread(target=self._run_l2_neighbors, args=(host, community, port))
        thread.daemon = True
        thread.start()

    def _run_l2_neighbors(self, host, community, port):
        self.update_status("Consultando LLDP/CDP...")
        if not HAS_PYSNMP:
            err = f" (Error: {PYSNMP_IMPORT_ERROR})" if PYSNMP_IMPORT_ERROR else ""
            self.append_text(self.l2_text, f"❌ pysnmp no disponible en este entorno.{err}")
            self.append_text(self.l2_text, f"Python: {sys.executable}")
            self.append_text(self.l2_text, "Instala con: python -m pip install pysnmp")
            return
        self.append_text(self.l2_text, "=" * 80)
        self.append_text(self.l2_text, f"LLDP/CDP - {host}")
        self.append_text(self.l2_text, "=" * 80 + "\n")

        # LLDP standard
        lldp_sysname, _ = self.snmp_walk(host, community, "1.0.8802.1.1.2.1.4.1.1.9", port)
        lldp_portid, _ = self.snmp_walk(host, community, "1.0.8802.1.1.2.1.4.1.1.7", port)

        if lldp_sysname:
            self.append_text(self.l2_text, "LLDP Neighbors:")
            for oid, sysname in lldp_sysname.items():
                idx = oid.split("1.0.8802.1.1.2.1.4.1.1.9.")[-1]
                port_id = lldp_portid.get(f"1.0.8802.1.1.2.1.4.1.1.7.{idx}", "N/A")
                self.append_text(self.l2_text, f"- {sysname} | Port: {port_id}")
        else:
            self.append_text(self.l2_text, "LLDP: No data")

        # CDP (Cisco)
        cdp_dev, _ = self.snmp_walk(host, community, "1.3.6.1.4.1.9.9.23.1.2.1.1.6", port)
        cdp_port, _ = self.snmp_walk(host, community, "1.3.6.1.4.1.9.9.23.1.2.1.1.7", port)
        if cdp_dev:
            self.append_text(self.l2_text, "\nCDP Neighbors:")
            for oid, dev in cdp_dev.items():
                idx = oid.split("1.3.6.1.4.1.9.9.23.1.2.1.1.6.")[-1]
                port_id = cdp_port.get(f"1.3.6.1.4.1.9.9.23.1.2.1.1.7.{idx}", "N/A")
                self.append_text(self.l2_text, f"- {dev} | Port: {port_id}")
        else:
            self.append_text(self.l2_text, "\nCDP: No data")

        self.append_text(self.l2_text, "\n" + "=" * 80)
        self.update_status("LLDP/CDP completado")

    def run_l2_mac_table(self):
        """MAC/ARP tables via SNMP"""
        host = self.l2_host_entry.get().strip()
        community = self.l2_community_entry.get().strip() or "public"
        port = self.l2_port_entry.get().strip() or "161"
        if not host:
            messagebox.showerror("Error", "Ingresa IP/Host")
            return
        self.clear_text(self.l2_text)
        thread = threading.Thread(target=self._run_l2_mac_table, args=(host, community, port))
        thread.daemon = True
        thread.start()

    def _run_l2_mac_table(self, host, community, port):
        self.update_status("Consultando MAC/ARP...")
        if not HAS_PYSNMP:
            err = f" (Error: {PYSNMP_IMPORT_ERROR})" if PYSNMP_IMPORT_ERROR else ""
            self.append_text(self.l2_text, f"❌ pysnmp no disponible en este entorno.{err}")
            self.append_text(self.l2_text, f"Python: {sys.executable}")
            self.append_text(self.l2_text, "Instala con: python -m pip install pysnmp")
            return
        self.append_text(self.l2_text, "=" * 80)
        self.append_text(self.l2_text, f"MAC/ARP - {host}")
        self.append_text(self.l2_text, "=" * 80 + "\n")

        # FDB table (BRIDGE-MIB)
        fdb_port, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.17.4.3.1.2", port)
        base_port_ifindex, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.17.1.4.1.2", port)
        if_descr, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.2.2.1.2", port)

        if fdb_port:
            self.append_text(self.l2_text, "FDB (MAC -> Puerto):")
            for oid, bridge_port in fdb_port.items():
                mac = self._mac_from_oid_suffix(oid)
                ifindex = base_port_ifindex.get(f"1.3.6.1.2.1.17.1.4.1.2.{bridge_port}", "")
                iface = if_descr.get(f"1.3.6.1.2.1.2.2.1.2.{ifindex}", "N/A")
                self.append_text(self.l2_text, f"- {mac} -> bridge {bridge_port} -> ifIndex {ifindex} -> {iface}")
        else:
            self.append_text(self.l2_text, "FDB: No data")

        # ARP table
        arp_ip, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.3.1.1.3", port)
        arp_mac, _ = self.snmp_walk(host, community, "1.3.6.1.2.1.3.1.1.2", port)
        if arp_ip:
            self.append_text(self.l2_text, "\nARP (IP -> MAC):")
            for oid, ip in arp_ip.items():
                idx = oid.split("1.3.6.1.2.1.3.1.1.3.")[-1]
                mac = arp_mac.get(f"1.3.6.1.2.1.3.1.1.2.{idx}", "N/A")
                self.append_text(self.l2_text, f"- {ip} -> {mac}")
        else:
            self.append_text(self.l2_text, "\nARP: No data")

        self.append_text(self.l2_text, "\n" + "=" * 80)
        self.update_status("MAC/ARP completado")

    def _mac_from_oid_suffix(self, oid):
        try:
            parts = oid.split(".")[-6:]
            return ":".join([f"{int(p):02x}" for p in parts])
        except Exception:
            return "N/A"

    # ==================== IPERF3 ====================

    def run_iperf3(self):
        host = self.iperf_host_entry.get().strip()
        port = self.iperf_port_entry.get().strip() or "5201"
        duration = self.iperf_time_entry.get().strip() or "10"
        if not host:
            messagebox.showerror("Error", "Ingresa servidor iperf3")
            return
        self.clear_text(self.perf_text)
        thread = threading.Thread(target=self._run_iperf3, args=(host, port, duration))
        thread.daemon = True
        thread.start()

    def _run_iperf3(self, host, port, duration):
        iperf_path = ""
        try:
            iperf_path = self.iperf_path_entry.get().strip()
        except Exception:
            iperf_path = ""
        if iperf_path:
            if not os.path.isfile(iperf_path):
                self.append_text(self.perf_text, f"❌ Ruta iperf3 inválida: {iperf_path}")
                return
            iperf_exe = iperf_path
        else:
            iperf_exe = shutil.which("iperf3")
            if not iperf_exe:
                self.append_text(self.perf_text, "❌ iperf3 no encontrado en PATH.")
                self.append_text(self.perf_text, "Instala iperf3 o indica la ruta en el campo.")
                return
        self.update_status("Ejecutando iperf3...")
        proto = self.iperf_proto.get()
        reverse = self.iperf_reverse.get()
        bw = self.iperf_bw_entry.get().strip() or "50M"

        cmd = [iperf_exe, "-c", host, "-p", str(port), "-t", str(duration), "-J"]
        if reverse:
            cmd.append("-R")
        if proto.upper() == "UDP":
            cmd.extend(["-u", "-b", bw])

        out, err, code = self.run_command_capture(cmd, timeout=int(duration) + 15)
        if code != 0:
            self.append_text(self.perf_text, f"❌ Error iperf3: {err or out}")
            self.update_status("Error en iperf3")
            return

        self.append_text(self.perf_text, "=" * 80)
        self.append_text(self.perf_text, f"IPERF3 {proto} -> {host}:{port}")
        self.append_text(self.perf_text, "=" * 80 + "\n")

        try:
            data = json.loads(out)
            if proto.upper() == "UDP":
                summary = data.get("end", {}).get("sum", {})
                bitrate = summary.get("bits_per_second", 0) / 1e6
                jitter = summary.get("jitter_ms", 0)
                lost = summary.get("lost_percent", 0)
                self.append_text(self.perf_text, f"Throughput: {bitrate:.2f} Mbps")
                self.append_text(self.perf_text, f"Jitter: {jitter:.2f} ms")
                self.append_text(self.perf_text, f"Pérdida: {lost:.2f}%")
            else:
                summary = data.get("end", {}).get("sum_received", {})
                bitrate = summary.get("bits_per_second", 0) / 1e6
                self.append_text(self.perf_text, f"Throughput: {bitrate:.2f} Mbps")
            self.append_text(self.perf_text, "\n" + "=" * 80)
        except Exception:
            self.append_text(self.perf_text, out)

        self.update_status("iperf3 completado")

    def select_iperf_path(self):
        """Seleccionar ruta a iperf3.exe"""
        path = filedialog.askopenfilename(
            title="Seleccionar iperf3.exe",
            filetypes=[("iperf3.exe", "iperf3.exe"), ("Ejecutables", "*.exe"), ("Todos", "*.*")]
        )
        if not path:
            return
        self.iperf_path_entry.delete(0, 'end')
        self.iperf_path_entry.insert(0, path)

    # ==================== QoS / Latency / MOS ====================

    def start_tcp_latency(self):
        host = self.qos_host_entry.get().strip()
        port = self.qos_port_entry.get().strip() or "443"
        runs = int(self.qos_runs_entry.get().strip() or "10")
        timeout = float(self.qos_timeout_entry.get().strip() or "2.5")
        if not host:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.qos_text)
        thread = threading.Thread(target=self.run_tcp_latency, args=(host, port, runs, timeout))
        thread.daemon = True
        thread.start()

    def run_tcp_latency(self, host, port, runs, timeout):
        self.update_status("Midiendo latencia TCP...")
        self.append_text(self.qos_text, "=" * 80)
        self.append_text(self.qos_text, f"TCP LATENCY: {host}:{port} (runs={runs}, timeout={timeout}s)")
        self.append_text(self.qos_text, "=" * 80 + "\n")

        latencies = []
        try:
            if HAS_TCP_LATENCY:
                latencies = measure_latency(host=host, port=int(port), runs=runs, timeout=timeout)
            else:
                # Fallback usando TCP connect
                for _ in range(runs):
                    ok, ms = self.tcp_connect_test(host, port, timeout=timeout)
                    if ok and ms is not None:
                        latencies.append(ms)
        except Exception as e:
            self.append_text(self.qos_text, f"❌ Error TCP latency: {e}")
            self.update_status("Error en TCP latency")
            return

        if not latencies:
            err = f" (Error: {TCP_LATENCY_IMPORT_ERROR})" if TCP_LATENCY_IMPORT_ERROR else ""
            self.append_text(self.qos_text, f"❌ No se pudo medir latencia TCP.{err}")
            self.update_status("Sin datos TCP latency")
            return

        avg = sum(latencies) / len(latencies)
        mn = min(latencies)
        mx = max(latencies)
        jitter = self._stdev_safe(latencies)
        self.append_text(self.qos_text, f"Avg: {avg:.2f} ms | Min: {mn:.2f} ms | Max: {mx:.2f} ms")
        self.append_text(self.qos_text, f"Jitter (stdev): {jitter:.2f} ms")
        self.append_text(self.qos_text, "\n" + "=" * 80)
        self.update_status("TCP latency completado")

        self.last_qos_stats["latency_ms"] = round(avg, 2)
        self.last_qos_stats["jitter_ms"] = round(jitter, 2)
        self._fill_mos_fields()

    def start_icmp_jitter(self):
        host = self.qos_host_entry.get().strip()
        runs = int(self.qos_runs_entry.get().strip() or "10")
        timeout = float(self.qos_timeout_entry.get().strip() or "2.5")
        if not host:
            messagebox.showerror("Error", "Ingresa un host")
            return
        self.clear_text(self.qos_text)
        thread = threading.Thread(target=self.run_icmp_jitter, args=(host, runs, timeout))
        thread.daemon = True
        thread.start()

    def run_icmp_jitter(self, host, runs, timeout):
        self.update_status("Midiendo jitter ICMP...")
        self.append_text(self.qos_text, "=" * 80)
        self.append_text(self.qos_text, f"ICMP JITTER: {host} (runs={runs}, timeout={timeout}s)")
        self.append_text(self.qos_text, "=" * 80 + "\n")

        latencies = []
        for _ in range(runs):
            try:
                if HAS_PING3:
                    ping3.EXCEPTIONS = True
                    ms = ping3.ping(host, timeout=timeout)
                    if ms is not None:
                        latencies.append(ms * 1000.0)
                else:
                    ok, ms = self.ping_latency(host)
                    if ok and ms is not None:
                        latencies.append(ms)
            except Exception:
                pass
            time.sleep(0.2)

        loss_pct = 0
        if runs > 0:
            loss_pct = ((runs - len(latencies)) / runs) * 100.0

        if not latencies:
            err = f" (Error: {PING3_IMPORT_ERROR})" if PING3_IMPORT_ERROR else ""
            self.append_text(self.qos_text, f"❌ No se pudo medir jitter ICMP.{err}")
            self.update_status("Sin datos ICMP")
            return

        avg = sum(latencies) / len(latencies)
        mn = min(latencies)
        mx = max(latencies)
        jitter = self._stdev_safe(latencies)
        self.append_text(self.qos_text, f"Avg: {avg:.2f} ms | Min: {mn:.2f} ms | Max: {mx:.2f} ms")
        self.append_text(self.qos_text, f"Jitter (stdev): {jitter:.2f} ms | Loss: {loss_pct:.2f}%")
        self.append_text(self.qos_text, "\n" + "=" * 80)
        self.update_status("ICMP jitter completado")

        self.last_qos_stats["latency_ms"] = round(avg, 2)
        self.last_qos_stats["jitter_ms"] = round(jitter, 2)
        self.last_qos_stats["loss_pct"] = round(loss_pct, 2)
        self._fill_mos_fields()

    def _stdev_safe(self, values):
        if not values or len(values) < 2:
            return 0.0
        mean = sum(values) / len(values)
        var = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
        return var ** 0.5

    def _fill_mos_fields(self):
        if self.last_qos_stats["latency_ms"] is not None:
            self.mos_latency_entry.delete(0, 'end')
            self.mos_latency_entry.insert(0, str(self.last_qos_stats["latency_ms"]))
        if self.last_qos_stats["jitter_ms"] is not None:
            self.mos_jitter_entry.delete(0, 'end')
            self.mos_jitter_entry.insert(0, str(self.last_qos_stats["jitter_ms"]))
        if self.last_qos_stats["loss_pct"] is not None:
            self.mos_loss_entry.delete(0, 'end')
            self.mos_loss_entry.insert(0, str(self.last_qos_stats["loss_pct"]))

    def calc_mos_from_fields(self):
        try:
            latency = float(self.mos_latency_entry.get().strip() or "0")
            jitter = float(self.mos_jitter_entry.get().strip() or "0")
            loss = float(self.mos_loss_entry.get().strip() or "0")
        except Exception:
            messagebox.showerror("Error", "Valores inválidos para MOS")
            return

        mos = self.calculate_mos_score(latency, jitter, loss)
        quality = "Excelente" if mos > 4 else "Bueno" if mos > 3.5 else "Aceptable" if mos > 3 else "Pobre"
        self.append_text(self.qos_text, f"MOS: {mos} ({quality})")

    def calculate_mos_score(self, latency_ms, jitter_ms, packet_loss_pct):
        effective_latency = latency_ms + (jitter_ms * 2) + 10
        if effective_latency < 160:
            delay_impairment = effective_latency / 40
        else:
            delay_impairment = (effective_latency - 120) / 10
        equipment_impairment = 0
        loss_impairment = packet_loss_pct * 2.5
        r_factor = 93.2 - delay_impairment - equipment_impairment - loss_impairment
        if r_factor < 0:
            return 1.0
        if r_factor > 100:
            return 4.5
        mos = 1 + 0.035 * r_factor + 7e-6 * r_factor * (r_factor - 60) * (100 - r_factor)
        return round(mos, 2)

    # ==================== UTILIDADES SISTEMA ====================

    def get_default_gateway(self):
        """Obtener gateway por defecto"""
        try:
            if HAS_NETIFACES:
                gws = netifaces.gateways()
                default = gws.get('default', {})
                if netifaces.AF_INET in default:
                    return default[netifaces.AF_INET][0]
            # fallback por comandos
            if platform.system().lower() == 'windows':
                out, _, _ = self.run_command_capture(["route", "print"])
                m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
                return m.group(1) if m else None
            else:
                out, _, _ = self.run_command_capture(["ip", "r"])
                m = re.search(r"default via (\S+)", out)
                return m.group(1) if m else None
        except Exception:
            return None

    def get_system_dns_servers(self):
        """Obtener DNS del sistema"""
        servers = []
        try:
            if HAS_DNS:
                resolver = dns.resolver.Resolver()
                servers = resolver.nameservers or []
            if not servers and os.path.exists("/etc/resolv.conf"):
                with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.strip().startswith("nameserver"):
                            servers.append(line.split()[1])
        except Exception:
            pass
        return servers

    # ==================== WIZARD ====================

    def run_guided_diagnosis(self):
        scenario = self.wizard_scenario.get()
        target = self.wizard_target_entry.get().strip()
        domain = self.wizard_domain_entry.get().strip() or "example.com"
        self.clear_text(self.wizard_text)
        thread = threading.Thread(target=self._run_guided_diagnosis, args=(scenario, target, domain))
        thread.daemon = True
        thread.start()

    def _run_guided_diagnosis(self, scenario, target, domain):
        self.update_status("Ejecutando diagnóstico guiado...")
        self.append_text(self.wizard_text, "=" * 80)
        self.append_text(self.wizard_text, f"DIAGNÓSTICO GUIADO: {scenario}")
        self.append_text(self.wizard_text, "=" * 80 + "\n")

        gateway = self.get_default_gateway()
        if gateway:
            self.append_text(self.wizard_text, f"Gateway detectado: {gateway}")
            ok, ms = self.ping_latency(gateway)
            self.append_text(self.wizard_text, f"Ping gateway: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")

        if scenario == "No tengo internet":
            ok, ms = self.ping_latency("8.8.8.8")
            self.append_text(self.wizard_text, f"Ping 8.8.8.8: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
            if HAS_DNS:
                ok, ms = self.dns_query_test("8.8.8.8")
                self.append_text(self.wizard_text, f"DNS 8.8.8.8: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
            self.append_text(self.wizard_text, "\nTrace hacia 8.8.8.8:")
            self.run_command_stream(["tracert" if platform.system().lower() == 'windows' else "traceroute", "8.8.8.8"], self.wizard_text)

        elif scenario == "No resuelve DNS":
            self.append_text(self.wizard_text, f"Consulta DNS: {domain}")
            if HAS_DNS:
                ok, ms = self.dns_query_test("8.8.8.8")
                self.append_text(self.wizard_text, f"DNS externo 8.8.8.8: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.resolve(domain, "A")
                    self.append_text(self.wizard_text, "DNS local: OK")
                except Exception as e:
                    self.append_text(self.wizard_text, f"DNS local: FAIL ({e})")

        elif scenario == "Servicio HTTPS caído":
            if not target:
                self.append_text(self.wizard_text, "⚠️ Indica Host objetivo")
            else:
                ok, ms = self.tcp_connect_test(target, 443)
                self.append_text(self.wizard_text, f"TCP 443: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
                self.append_text(self.wizard_text, "TLS:")
                self._check_tls_cert(target, "443", self.wizard_text)

        elif scenario == "RDP no conecta":
            if not target:
                self.append_text(self.wizard_text, "⚠️ Indica Host objetivo")
            else:
                ok, ms = self.ping_latency(target)
                self.append_text(self.wizard_text, f"Ping: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
                ok, ms = self.tcp_connect_test(target, 3389)
                self.append_text(self.wizard_text, f"TCP 3389: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")

        elif scenario == "Wi-Fi lento":
            if gateway:
                ok, ms = self.ping_latency(gateway)
                self.append_text(self.wizard_text, f"Ping gateway: {'OK' if ok else 'FAIL'} ({ms if ms else '-'} ms)")
            self.append_text(self.wizard_text, "Sugerencia: ejecutar Perf LAN con iperf3 contra servidor interno.")

        self.append_text(self.wizard_text, "\n" + "=" * 80)
        self.update_status("Diagnóstico guiado completado")

    # ==================== EVIDENCE PACK ====================

    def collect_evidence_data(self):
        """Recolectar datos de evidencia"""
        meta = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "operator": self.operator_entry.get().strip(),
            "sector": self.sector_entry.get().strip(),
            "ticket": self.ticket_entry.get().strip(),
            "motivo": self.motivo_entry.get().strip(),
            "app_version": self.app_version,
            "host": socket.gethostname(),
            "os": platform.platform(),
            "user": getpass.getuser(),
        }

        inputs = {
            "ip_range": self.ip_range_entry.get().strip(),
            "port_target": self.port_target_entry.get().strip(),
            "port_preset": self.port_preset.get(),
            "custom_ports": self.custom_ports_entry.get().strip(),
            "ping_target": self.ping_target_entry.get().strip(),
            "ping_count": self.ping_count.get(),
            "dns_domain": self.dns_domain_entry.get().strip(),
            "dns_record_type": self.dns_record_type.get(),
            "subnet_input": self.subnet_input.get().strip(),
            "whois_input": self.whois_input.get().strip(),
            "ipinfo_entry": self.ipinfo_entry.get().strip(),
            "adv_trace_target": getattr(self, "adv_trace_target_entry", None).get().strip() if hasattr(self, "adv_trace_target_entry") else "",
            "dns_pro_domain": getattr(self, "dns_pro_domain_entry", None).get().strip() if hasattr(self, "dns_pro_domain_entry") else "",
            "tls_host": getattr(self, "tls_host_entry", None).get().strip() if hasattr(self, "tls_host_entry") else "",
            "snmp_host": getattr(self, "snmp_host_entry", None).get().strip() if hasattr(self, "snmp_host_entry") else "",
        }

        outputs = {}
        for name, widget in self.output_widgets.items():
            try:
                outputs[name] = widget.get('1.0', 'end-1c')
            except Exception:
                outputs[name] = ""

        evidence = {
            "meta": meta,
            "inputs": inputs,
            "outputs": outputs,
            "matrix_results": self.last_matrix_results,
            "logs": self.log_entries,
        }
        return evidence

    def format_evidence_text(self, evidence):
        """Formatear evidencia en texto humano"""
        lines = []
        lines.append("EVIDENCE PACK - NETWORK TOOLS")
        lines.append("=" * 80)
        for k, v in evidence["meta"].items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append("INPUTS")
        lines.append("-" * 80)
        for k, v in evidence["inputs"].items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append("OUTPUTS")
        lines.append("-" * 80)
        for name, content in evidence["outputs"].items():
            lines.append(f"[{name}]")
            lines.append(content)
            lines.append("")
        return "\n".join(lines)

    def generate_evidence_pack(self):
        """Generar carpeta/zip con evidencia"""
        base_dir = filedialog.askdirectory(title="Selecciona carpeta para evidencia")
        if not base_dir:
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder = os.path.join(base_dir, f"evidence_{ts}")
        os.makedirs(folder, exist_ok=True)

        evidence = self.collect_evidence_data()
        json_path = os.path.join(folder, "evidence.json")
        txt_path = os.path.join(folder, "evidence.txt")
        csv_path = os.path.join(folder, "evidence.csv")
        log_path = os.path.join(folder, "execution.log")
        matrix_path = os.path.join(folder, "matrix.csv")

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(evidence, f, indent=2, ensure_ascii=False)
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(self.format_evidence_text(evidence))

        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "level", "module", "message"])
            for row in self.log_entries:
                writer.writerow([row.get("timestamp"), row.get("level"), row.get("module"), row.get("message")])

        with open(log_path, "w", encoding="utf-8") as f:
            for row in self.log_entries:
                f.write(f"{row.get('timestamp')} [{row.get('level')}] {row.get('module')} - {row.get('message')}\n")

        if self.last_matrix_results:
            with open(matrix_path, "w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["host", "test", "status", "latency_ms"])
                for row in self.last_matrix_results:
                    writer.writerow([row.get("host"), row.get("test"), row.get("status"), row.get("latency_ms")])

        zip_path = None
        if self.evidence_zip_var.get():
            zip_path = os.path.join(base_dir, f"evidence_{ts}.zip")
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(folder):
                    for name in files:
                        full = os.path.join(root, name)
                        arc = os.path.relpath(full, folder)
                        zf.write(full, arc)

        msg = f"Evidencia generada en:\n{folder}"
        if zip_path:
            msg += f"\nZIP: {zip_path}"
        messagebox.showinfo("Evidencia", msg)
        
    def export_results(self, text_widget):
        """Exportar resultados a archivo"""
        content = text_widget.get('1.0', 'end-1c')
        
        if not content.strip():
            messagebox.showwarning("Advertencia", "No hay contenido para exportar")
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Archivo de texto", "*.txt"), 
                      ("CSV", "*.csv"),
                      ("JSON", "*.json"),
                      ("Todos los archivos", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(content)
                messagebox.showinfo("Éxito", f"Resultados exportados a:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo exportar: {str(e)}")


def main():
    """Función principal"""
    root = tk.Tk()
    app = NetworkToolsApp(root)
    
    # Centrar ventana
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f'{width}x{height}+{x}+{y}')
    
    root.mainloop()


if __name__ == "__main__":
    main()



