-- +goose Up
UPDATE eula_documents SET is_active = FALSE WHERE is_active = TRUE;

INSERT INTO eula_documents (version, title, effective_date, content, content_sha256, is_active)
SELECT
    '1.0.1',
    'Crochetee End-User License Agreement (EULA)',
    '2026-12-17',
    v.body,
    encode(sha256(convert_to(v.body, 'UTF8')), 'hex'),
    TRUE
FROM (
    VALUES (
$eula$END-USER LICENSE AGREEMENT (EULA) — Crochetee (Version 1.0.1)

1. PERSONAL PROJECT NOTICE
Crochetee is an independent personal and experimental software project provided for personal, creative, and non-commercial use. It is not an enterprise or guaranteed commercial service.

2. LICENSE GRANT
Subject to your acceptance of and compliance with this Agreement, you are granted a limited, non-exclusive, non-transferable, revocable license to access and use Crochetee for creating and viewing crochet patterns.

3. NO WARRANTY ("AS IS")
THE SERVICE IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AVAILABILITY, OR NON-INFRINGEMENT.

4. NO RESPONSIBILITY FOR DATA OR DATA LOSS
THE OPERATOR MAKES NO GUARANTEE REGARDING DATA PERSISTENCE, SECURITY, BACKUPS, OR UPTIME. WE ARE NOT RESPONSIBLE OR LIABLE FOR ANY LOSS, CORRUPTION, UNAUTHORIZED ACCESS, OR DELETION OF YOUR ACCOUNT, PATTERNS, OR SAVED DATA. YOU ARE SOLELY RESPONSIBLE FOR MAINTAINING YOUR OWN BACKUPS OF ANY PATTERNS OR INFORMATION YOU STORE ON THIS SERVICE.

5. LIMITATION OF LIABILITY
TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL THE AUTHOR OR OPERATOR OF Crochetee BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES ARISING OUT OF OR RELATED TO YOUR USE OF, OR INABILITY TO USE, THE SERVICE.

6. MODIFICATION & TERMINATION
The operator may modify, suspend, or discontinue the service, or delete stored data, at any time without notice or liability.

7. UPDATES TO THIS EULA
This EULA may be updated from time to time under a new version number. Continued use of account features after an update may require accepting the latest version.$eula$
    )
) AS v(body)
ON CONFLICT (version) DO NOTHING;

-- +goose Down
DELETE FROM eula_documents WHERE version = '1.0.1';
UPDATE eula_documents SET is_active = TRUE WHERE version = '1.0.0';
