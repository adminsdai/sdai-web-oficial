# Arquitectura de Cumplimiento y Cadena de Custodia del Consentimiento
## Solución de Gobernanza para Tratamiento de Datos Personales en Interfaces Web
**Marco Normativo:** Ley N° 21.719 (Chile) · ISO/IEC 27701:2019 (PIMS) · ISO/IEC 27001:2022 (ISMS)  
**Clasificación:** Documentación Técnica y Comercial de Especificación Arquitectónica (Whitepaper / B2B Offering)

---

## 1. Resumen Ejecutivo y Propuesta de Valor (B2B)

Con la promulgación de la **Ley N° 21.719 de Protección de Datos Personales de Chile**, las empresas y organizaciones asumen la carga de la prueba sobre cada dato personal que tratan (**Principio de Responsabilidad o *Accountability***, Art. 3° letra h). El canal web (formularios de contacto, cotizadores y registros de leads) representa el **punto de entrada crítico de mayor riesgo regulatorio** para las organizaciones chilenas.

### 🚨 El Problema de las Soluciones Web Tradicionales
La inmensa mayoría de los formularios web actuales (plugins genéricos de WordPress como Contact Form 7, formularios incrustados de CRM o scripts simples) **no cumplen con el estándar de prueba jurídica que exige la Ley N° 21.719 ni con el control 7.2.1 de ISO/IEC 27701**, debido a que:
1. **No registran la versión del texto legal:** Si el titular de los datos disputa haber autorizado el contacto publicitario o comercial tras 1 año, la empresa no puede probar **qué redacción exacta tenía la Política de Privacidad** al momento del clic.
2. **Carecen de inmutabilidad y traza criptográfica:** Un registro en una base de datos SQL común puede ser editado por cualquier administrador del sistema (`UPDATE contact_messages SET consentGiven = 1`), invalidando su valor probatorio en una auditoría forense de la Agencia de Protección de Datos.
3. **Omisión de acuse bilateral:** No entregan al ciudadano un comprobante verificable con el texto y la estampilla de tiempo exacta de su autorización.

### 💡 La Solución: Motor Agnóstico de Consentimiento con Traza Criptográfica de 4 Capas
SDAI Chile ha diseñado e implementado una arquitectura de **Gobernanza por Diseño (*Privacy by Design*)** que transforma el formulario web en una **estación de auditoría inmutable**. Esta solución es fácilmente integrable en cualquier infraestructura de servidores (Hostinger, AWS, Azure, On-Premise) y ofrece a las empresas **blindaje legal y trazabilidad de nivel militar** para demostrar el consentimiento libre, informado, específico e inequívoco (Art. 12° de la Ley N° 21.719).

---

## 2. Arquitectura del Sistema (Visión ISO/IEC 27701)

El sistema opera bajo un modelo **Agnóstico de Confianza Cero (*Zero-Trust Consent Engine*)**, separando la captura en el cliente, la validación en el servidor y la persistencia en 4 capas de evidencia físicamente segregadas.

```mermaid
graph TD
    subgraph Frontend["Capa de Presentación (Browser / Cliente)"]
        F1["Formulario Web Opt-In #consent"] -->|Captura| F2["Congelamiento de Payload JS:\n• Texto exacto aceptado\n• Versión política (ej. 2026-06-22)\n• URL de origen (Referrer)"]
    end

    subgraph Server["Capa de Lógica y Seguridad (PHP Core / Backend)"]
        F2 -->|POST JSON HTTPS| S1["Validación Estricta en Servidor\n(Rechazo 400 si consent != true)"]
        S1 --> S2["Extracción Criptográfica y Técnica:\n• IP Real (Soporte Cloudflare/CDN)\n• User-Agent completo\n• Timestamp UTC (ISO 8601)"]
    end

    subgraph Storage["Capa de Custodia Redundante (4 Evidencias)"]
        S2 -->|1. Ledger SHA-256| E1[("Bitácora Append-Only\n(consent_log.jsonl)\nHash Encadenado prevHash + Data")]
        S2 -->|2. Base de Datos| E2[("MySQL / Prisma ORM\n(Tabla contact_messages)\nIndexado con recordHash")]
        S2 -->|3. Alerta Interna| E3["Correo Notificación Auditoría\n(webmaster@sdaichile.com)\nBloque Evidencia Ley 21.719"]
        S2 -->|4. Acuse Ciudadano| E4["Correo Comprobante Titular\n(Copia de texto, IP y UTC)\nEstándar de Transparencia"]
    end

    subgraph Security["Capa de Aislamiento y Blindaje (.htaccess)"]
        E1 -.-|403 Denied| SC1["Denegación total a .jsonl, .env, .log"]
        E2 -.-|SQL Injection Protection| SC2["Consultas Preparadas PDO"]
    end
```

---

## 3. Especificación Técnica de los Componentes y Mapeo Normativo

### A. Frontend: Congelamiento Criptográfico del Contexto de Aceptación
* **Componente:** `src/components/Contact.astro`
* **Estándar ISO 27701:** Control 7.2.2 *(Obtención y registro del consentimiento)*.
* **Mecanismo:** El checkbox `#consent` es estrictamente **desmarcado por defecto** (*Opt-in* inequívoco, prohibición legal de casillas premarcadas). Al activarse el evento `submit`, el script no solo envía los datos del contacto, sino que **inyecta y congela** en el objeto JSON cuatro metadatos inmutables de contexto:
  ```json
  {
    "consent": true,
    "consentText": "Acepto la Política de Privacidad de SDAI Chile conforme a la Ley N° 21.719...",
    "policyVersion": "2026-06-22",
    "pageUrl": "https://sdaichile.com/#contacto"
  }
  ```
  *Beneficio para el cliente B2B:* Si la empresa actualiza su política en 2027, los registros históricos conservan el texto exacto bajo el cual el ciudadano consintió en 2026.

### B. Backend: Resolución de Identidad y Validación de Doble Barrera
* **Componente:** `public/contact.php` y `public/db.php`
* **Estándar ISO 27001 / 27701:** Control 6.12.1 *(Protección de registros e IP)*.
* **Mecanismo:** 
  1. **Doble Validación:** Aunque el navegador aplique `required`, el backend en PHP intercepta la petición y valida de forma independiente que `consentGiven === true`. Si es falso, aborta con `HTTP 400 Bad Request`.
  2. **Resolución de IP tras Proxy/CDN:** Implementa la función `sdai_client_ip()` que evalúa cabeceras `HTTP_CF_CONNECTING_IP` (Cloudflare) y `HTTP_X_FORWARDED_FOR` antes del `REMOTE_ADDR`, asegurando registrar la IP pública real del ciudadano y no la del firewall perimetral.
  3. **Estampilla de Tiempo Universal:** Todo evento se sella usando `gmdate('Y-m-d\TH:i:s\Z')` en formato **UTC (Tiempo Universal Coordinado)**, eliminando distorsiones o ambigüedades en auditorías internacionales o cambios de horario de verano/invierno en Chile.

---

## 4. Las 4 Capas de Persistencia de Evidencia (Cadena de Custodia)

Para garantizar la inmutabilidad y disponibilidad del respaldo probatorio ante la futura Agencia Nacional de Protección de Datos Personales, la solución persiste la información en **4 mecanismos paralelos y autocontenidos**:

| Capa de Evidencia | Tecnología / Destino | Función Jurídico-Técnica (Ley N° 21.719 & ISO 27701) | Nivel de Inmutabilidad |
|---|---|---|---|
| **Capa 1: Bitácora Ledger SHA-256** | `consent_log.jsonl` (Archivo plano en servidor) | **Integridad y Antimanipulación (*Tamper-Evidence*):** Cada registro calcula su `hash` combinando el `prevHash` del bloque anterior más su propio contenido. Si un atacante o DBA altera un carácter en el historial, la cadena matemática se rompe, probando la adulteración. Operación *Append-Only*. | 🟢 **Extrema (Cadena criptográfica tipo Blockchain local)** |
| **Capa 2: Base de Datos Relacional** | MySQL (`contact_messages`) / Prisma ORM | **Gestión Operativa y Derechos ARCO:** Almacena todos los campos normalizados + `recordHash`. Permite a la empresa buscar rápidamente un lead, gestionar portabilidad, oposición o supresión de datos en el panel administrativo (`admin-dashboard.php`). | 🟡 **Alta (Protegida por PDO Prepared Statements y control de acceso hPanel)** |
| **Capa 3: Alerta Interna del Responsable** | Correo SMTP a `contacto@sdaichile.com` | **Respaldo Fuera de Banda (*Out-of-Band Backup*):** Envía de inmediato una copia con el bloque estructurado de evidencia al servidor de correo corporativo. Crea un historial ajeno e independiente del servidor web. | 🟢 **Alta (Custodiado en servidores e infraestructura de correo independiente)** |
| **Capa 4: Acuse de Recibo al Titular** | Correo SMTP de Confirmación al Ciudadano | **Transparencia y Bilateralidad (Art. 12° Ley 21.719):** Otorga al ciudadano su propio comprobante con fecha UTC, IP y el texto legal que aceptó. Demuestra buena fe comercial y reduce disputas de contacto no solicitado (*Spam/Phishing*). | 🟢 **Absoluta (El comprobante queda en la bandeja de entrada del titular)** |

---

## 5. Diseño del Modelo Relacional (Esquema SQL / Prisma)

La estructura de base de datos está normalizada para correlacionar la información comercial del lead con los atributos técnicos forenses exigidos en auditorías ISO 27701:

```sql
CREATE TABLE IF NOT EXISTS `contact_messages` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(255) NOT NULL,               -- Identificación del titular
  `email` VARCHAR(255) NOT NULL,              -- Canal principal / Identificador de datos
  `message` TEXT NOT NULL,                    -- Consulta o solicitud original
  `status` VARCHAR(50) NOT NULL DEFAULT 'PENDING', -- Estado PIMS (PENDING, CONTACTED, ARCHIVED)
  `consentGiven` TINYINT(1) NOT NULL DEFAULT 0,    -- Flag explícito de Opt-In (1 = Otorgado)
  `consentText` TEXT NULL,                    -- Literal exacto legal aceptado
  `policyVersion` VARCHAR(50) NULL,           -- Versión de la Política (ej. "2026-06-22")
  `ipAddress` VARCHAR(45) NULL,               -- IP del cliente (Soporta IPv4 e IPv6)
  `userAgent` VARCHAR(500) NULL,              -- Huella digital del navegador / dispositivo
  `originUrl` VARCHAR(500) NULL,              -- Página desde donde se otorgó el consentimiento
  `consentTimestampUtc` VARCHAR(30) NULL,     -- Estampilla de tiempo en formato UTC ISO 8601
  `recordHash` VARCHAR(64) NULL,              -- Enlace criptográfico con el Ledger JSONL (SHA-256)
  `createdAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP -- Fecha de registro en motor SQL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

---

## 6. Controles de Seguridad Perimetral y Aislamiento (`.htaccess`)

El cumplimiento normativo carece de validez si la infraestructura subyacente presenta vulnerabilidades que permitan la exfiltración o el borrado de evidencias. El sistema incorpora blindaje perimetral a nivel de servidor web Apache (`public/.htaccess`):

1. **Aislamiento de Ficheros de Evidencia y Credenciales (Control ISO 27001 A.9.1 / A.12.4):**
   ```apache
   <FilesMatch "\.(env|jsonl|log|sql)$">
       Require all denied
   </FilesMatch>
   ```
   *Efecto:* Impide que cualquier atacante o escáner automatizado pueda descargar mediante la URL (`https://empresa.cl/consent_log.jsonl` o `/.env`) las bitácoras de auditoría, contraseñas de bases de datos o el historial de consentimientos. Retorna `403 Forbidden`.

2. **Cabeceras de Seguridad Hardened (HSTS y Anti-Clickjacking):**
   * `Strict-Transport-Security (HSTS)`: Obliga a que la comunicación entre el ciudadano y el servidor ocurra exclusivamente por canal cifrado TLS/HTTPS, impidiendo que el consentimiento sea interceptado mediante ataques *Man-in-the-Middle*.
   * `X-Frame-Options SAMEORIGIN`: Impide el secuestro de clic (*Clickjacking*), garantizando que el usuario no esté marcando la casilla de consentimiento engañado dentro de un iframe invisible montado por un tercero.

---

## 7. Argumentario de Venta B2B: ¿Por qué una empresa debe contratar esta solución?

Cuando ofrezcas o implementes esta arquitectura para clientes corporativos, utiliza estos **5 pilares de rentabilidad y blindaje jurídico**:

* 🏛️ **1. Blindaje ante Sanciones de la Ley N° 21.719:** Las multas por infracciones a la ley chilena de datos personales alcanzan hasta las **5.000 UTM (más de $330 millones de pesos chilenos)**, e incluso el 2% a 4% de los ingresos anuales para reincidentes. Esta solución transforma un formulario web de un "punto ciego de riesgo" en una **defensa legal irrefutable**.
* 🔐 **2. Certificación y Alineamiento ISO/IEC 27701:** Si el cliente busca certificar o revalidar sus normas ISO 27001 / ISO 27701, este módulo aporta la evidencia directa para cerrar las auditorías de los controles **7.2.1 (Identificación de base de licitud)** y **7.2.2 (Demostración de consentimiento)** sin observaciones no conformes.
* ⚡ **3. Cero Dependencia de Terceros y Cero Latencia (Sovereign Data):** A diferencia de usar herramientas externas en la nube (como Typeform, Supabase o HubSpot) donde los datos de ciudadanos chilenos viajan por servidores en el extranjero (sujetos a complejas cláusulas de transferencia internacional en el Art. 26° de la ley), esta solución corre **100% en el hosting local o corporativo del cliente (Hostinger, Azure Chile, etc.)**. Los datos nunca salen del control de la empresa.
* ⛓️ **4. Auditoría Forense Criptográfica (Inmutabilidad demostrable):** Ningún CRM tradicional entrega un *Hash SHA-256 encadenado* por lead. Si una contraparte alega que su registro de contacto fue "inventado o alterado" por el equipo de ventas, el hash criptográfico del `consent_log.jsonl` demuestra matemáticamente ante un juez o perito informático que el registro está intacto desde el segundo en que se hizo clic.
* 📈 **5. Confianza Digital que aumenta la Conversión:** El envío automático del comprobante bilateral al correo del usuario proyecta una imagen de máxima seriedad, transparencia y modernidad corporativa, posicionando a la empresa como un líder en ética de datos y gobernanza digital.

---
*Documentación generada por el Equipo de Gobernanza y Arquitectura de Sistemas — SDAI Chile SpA (2026).*
