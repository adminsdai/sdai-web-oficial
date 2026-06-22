-- Script de Creación de Tabla en MySQL para Hostinger
-- Registro de contacto y consentimiento conforme a la Ley N° 21.719
-- Ejecutar en phpMyAdmin (hPanel de Hostinger) sobre la base de datos creada.

CREATE TABLE IF NOT EXISTS `contact_messages` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(255) NOT NULL,
  `email` VARCHAR(255) NOT NULL,
  `message` TEXT NOT NULL,
  `status` VARCHAR(50) NOT NULL DEFAULT 'PENDING',
  `consentGiven` TINYINT(1) NOT NULL DEFAULT 0,
  `consentText` TEXT NULL,
  `policyVersion` VARCHAR(50) NULL,
  `ipAddress` VARCHAR(45) NULL,
  `userAgent` VARCHAR(500) NULL,
  `originUrl` VARCHAR(500) NULL,
  `consentTimestampUtc` VARCHAR(30) NULL,
  `recordHash` VARCHAR(64) NULL,
  `createdAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Si ya tenías la tabla con la versión anterior, ejecuta en su lugar estas columnas:
-- ALTER TABLE `contact_messages`
--   ADD COLUMN `policyVersion` VARCHAR(50) NULL AFTER `consentText`,
--   ADD COLUMN `userAgent` VARCHAR(500) NULL AFTER `ipAddress`,
--   ADD COLUMN `originUrl` VARCHAR(500) NULL AFTER `userAgent`,
--   ADD COLUMN `consentTimestampUtc` VARCHAR(30) NULL AFTER `originUrl`,
--   ADD COLUMN `recordHash` VARCHAR(64) NULL AFTER `consentTimestampUtc`;
