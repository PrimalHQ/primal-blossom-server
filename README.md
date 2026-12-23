<br />

<div align="center">
    <img src="https://primal.net/assets/logo_fire-409917ad.svg" alt="Logo" width="80" height="80">
</div>

# Primal Blossom Server

A Nostr-based media server implementing Blossom protocol [https://github.com/hzrd149/blossom].

## Features

- Media upload and storage (images, videos, files)
- Media metadata stripping using ExifTool and FFmpeg
- PostgreSQL-backed storage management
- Nostr event-based authentication
- Content delivery via local storage or CDN
- Sub-process sandboxing capabilities
- Rolling upgrades and zero-downtime deployment

## Architecture Overview

```mermaid
graph TD
    A[Client] -->|Nostr Event Auth & Media Files| B(Primal Blossom Server)
    B -->|DB Storage| C[PostgreSQL]
    B -->|Media Files| D[Local Storage]
    B -.->|Advanced Media Processing| E[Processing Nodes]
    E --> F[S3/CDN]
```

## Prerequisites

### System Requirements
- Nix (for development and runtime environment)
- PostgreSQL
- ExifTool
- FFmpeg

## Usage

- Create PostgreSQL database using `schema.sql`

- Insert at least one storage location into `media_storage_priority` table:

```sql
INSERT INTO media_storage_priority VALUES ('st1', 1000); -- should match local storages key in config file
```

- Create `primal-blossom-server-config.json` to match your database settings

- Run the following command:

```bash
nix develop -c sh -c '$rustup_init; DATABASE_URL="postgresql://..." RUST_BACKTRACE=1 $cargo +nightly run --quiet -- --config-file primal-blossom-server-config.json serve'
```

## API Endpoints

### Upload
```
PUT /upload
Authorization: Nostr <base64-encoded-auth-event>
X-SHA-256: <sha256sum>
Content-Type: application/octet-stream

<binary data>
```

### Upload with Metadata Stripping
```
PUT /media
Authorization: Nostr <base64-encoded-auth-event>
X-SHA-256: <sha256sum>
Content-Type: application/octet-stream

<binary data>
```

### Mirroring
```
PUT /mirror
Authorization: Nostr <base64-encoded-auth-event>
X-SHA-256: <sha256sum>
Content-Type: application/json

{
  "url": "https://blossom.example.net/SHA256.jpg"
}
```

### Download
```
GET /<sha256>
GET /<sha256>.<ext>
```

Answers a 302 to the blob's best copy. The redirect may be kept a day
(`Cache-Control: public, max-age=86400`), or 5 minutes while it points at the first-day local copy on
the media server; a 404 may be kept a minute.

### Resolving many blobs at once
```
POST /resolve
{"sha256": ["<sha256>", ...]}
```

For a backend that builds pages with many blobs: one request instead of one redirect per blob for
each reader. At most 500 hashes. The answer maps each hash (lower-case hex) to `null` where `GET`
would answer 404 (unknown, or blocked), else to
`{"url", "blossom_url", "type", "size", "stable"}`: `url` is where `GET` redirects, `blossom_url`
the blob's address on this server, and `stable` is false while `url` is the first-day local copy,
which is not to be kept for long. Not meant to be exposed publicly.

### Listing User Uploads
```
GET /list/<pubkey>
Authorization: Nostr <base64-encoded-auth-event>
```

### Deletion
```
DELETE /<sha256>.<ext>
X-SHA-256: <sha256sum>
Authorization: Nostr <base64-encoded-auth-event>
```

## Security Considerations

- Use Nginx as reverse proxy
- Enable sub-process sandboxing

## Database Schema

### Tables
- `media_uploads`: User media metadata
- `media_storage`: Storage location mapping
- `media_storage_priority`: Storage backend preferences
- `media_metadata_stripping`: Record of metadata removals

## License

This project is licensed under the MIT License.

## Acknowledgments

- Based on the Blossom protocol specifications
- Uses several open-source libraries (axum, sqlx, nostr-sdk)

