import sys
import logging

# Ruta a tu carpeta del proyecto
sys.path.insert(0, '/var/www/html/pki')

from app import app as application
