import aiosqlite
from datetime import datetime, timedelta, UTC
from typing import List, Optional, Dict, Any

DB_NAME = "silent-chat.db"

class Database:
    def __init__(self, db_name=DB_NAME):
        self.db_name = db_name

    def _connect(self):
        return aiosqlite.connect(self.db_name, timeout=5.0)

    async def init_db(self):
        async with self._connect() as conn:
            await conn.execute('PRAGMA journal_mode=WAL')
            await conn.execute('PRAGMA busy_timeout=5000')
            await conn.execute('PRAGMA synchronous=NORMAL')
            # User table
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    alias TEXT PRIMARY KEY,
                    publicKey TEXT NOT NULL
                )
            ''')

            # Messages table
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipientAlias TEXT NOT NULL,
                    senderAlias TEXT NOT NULL,
                    type TEXT NOT NULL,
                    encryptedMessage TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    serverTimestamp TEXT NOT NULL
                )
            ''')
            
            # Legacy clients omit clientMsgId. SQLite permits multiple NULLs.
            cursor = await conn.execute('PRAGMA table_info(messages)')
            if 'clientMsgId' not in {row[1] for row in await cursor.fetchall()}:
                await conn.execute('ALTER TABLE messages ADD COLUMN clientMsgId TEXT')
            cursor = await conn.execute('PRAGMA index_info(idx_messages_client)')
            idx_cols = [row[2] for row in await cursor.fetchall()]
            if idx_cols and idx_cols != ['senderAlias', 'recipientAlias', 'type', 'clientMsgId']:
                await conn.execute('DROP INDEX idx_messages_client')
            await conn.execute('''
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client
                ON messages (senderAlias, recipientAlias, type, clientMsgId)
            ''')

            # Files table - stores encrypted file content separately
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS files (
                    id TEXT PRIMARY KEY,
                    messageId INTEGER NOT NULL,
                    senderAlias TEXT NOT NULL,
                    recipientAlias TEXT NOT NULL,
                    encryptedContent TEXT NOT NULL,
                    createdAt TEXT,
                    FOREIGN KEY (messageId) REFERENCES messages (id)
                )
            ''')

            # Safe migration for existing databases created before createdAt existed
            cursor = await conn.execute('PRAGMA table_info(files)')
            cols = {row[1] for row in await cursor.fetchall()}
            if 'createdAt' not in cols:
                await conn.execute('ALTER TABLE files ADD COLUMN createdAt TEXT')

            # Server key-value config (stores auto-generated VAPID keypair across restarts)
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS server_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            ''')

            # Web Push subscriptions per user device
            await conn.execute('''
                CREATE TABLE IF NOT EXISTS push_subscriptions (
                    endpoint TEXT PRIMARY KEY,
                    userAlias TEXT NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    createdAt TEXT NOT NULL,
                    FOREIGN KEY (userAlias) REFERENCES users (alias)
                )
            ''')
            
            # Indexes for performance
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages (recipientAlias)')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages (serverTimestamp)')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_files_message ON files (messageId)')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_files_created_at ON files (createdAt)')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_push_subs_user ON push_subscriptions (userAlias)')
            
            await conn.commit()

    async def add_user(self, user_data: Dict[str, Any]) -> bool:
        async with self._connect() as conn:
            try:
                await conn.execute(
                    'INSERT INTO users (alias, publicKey) VALUES (?, ?)',
                    (user_data['alias'], user_data['publicKey'])
                )
                await conn.commit()
                return True
            except aiosqlite.IntegrityError:
                return False

    async def get_user(self, alias: str) -> Optional[Dict[str, Any]]:
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            cursor = await conn.execute('SELECT * FROM users WHERE alias = ?', (alias,))
            row = await cursor.fetchone()
            if row:
                return dict(row)
            return None

    async def add_message(self, message_data: Dict[str, Any], file_id=None, file_content=None) -> tuple[int, str, bool]:
        """Return the original relay ID, acceptance time and whether this was a new insert."""
        async with self._connect() as conn:
            cursor = await conn.execute('''
                INSERT INTO messages (recipientAlias, senderAlias, type, encryptedMessage, signature, serverTimestamp, clientMsgId)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(senderAlias, recipientAlias, type, clientMsgId) DO NOTHING
            ''', (
                message_data['recipientAlias'],
                message_data['senderAlias'],
                message_data['type'],
                message_data['encryptedMessage'],
                message_data['signature'],
                message_data['serverTimestamp'],
                message_data.get('clientMsgId'),
            ))
            if not cursor.rowcount:
                original = await conn.execute('''
                    SELECT id, serverTimestamp FROM messages
                    WHERE senderAlias = :senderAlias AND recipientAlias = :recipientAlias
                        AND type = :type AND clientMsgId = :clientMsgId
                ''', message_data)
                message_id, timestamp = await original.fetchone()
                return message_id, timestamp, False
            message_id = cursor.lastrowid
            if file_id is not None:
                await conn.execute('''
                    INSERT INTO files (id, messageId, senderAlias, recipientAlias, encryptedContent, createdAt)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (file_id, message_id, message_data['senderAlias'], message_data['recipientAlias'],
                      file_content, message_data['serverTimestamp']))
            await conn.commit()
            return message_id, message_data['serverTimestamp'], True

    async def get_message_times(self, alias, received_ids, sent_ids):
        # Older clients saved the arrival time instead of the original relay
        # time. Look up only the caller's own envelopes, without file bodies.
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            rows = []
            if received_ids:
                placeholders = ','.join('?' for _ in received_ids)
                cursor = await conn.execute(f'''
                    SELECT id, serverTimestamp, senderAlias AS peer, type
                    FROM messages WHERE recipientAlias = ? AND id IN ({placeholders})
                ''', (alias, *received_ids))
                rows.extend(dict(row) for row in await cursor.fetchall())
            if sent_ids:
                placeholders = ','.join('?' for _ in sent_ids)
                cursor = await conn.execute(f'''
                    SELECT id, serverTimestamp, recipientAlias AS peer, clientMsgId
                    FROM messages WHERE senderAlias = ? AND type IN ('TEXT', 'FILE')
                        AND clientMsgId IN ({placeholders})
                ''', (alias, *sent_ids))
                rows.extend(dict(row) for row in await cursor.fetchall())
            return rows

    async def get_messages(self, recipient_alias: str, since_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            query = 'SELECT * FROM messages WHERE recipientAlias = ?'
            params = [recipient_alias]
            
            if since_id is not None:
                query += ' AND id > ?'
                params.append(since_id)
                
            query += ' ORDER BY id ASC LIMIT ?'
            params.append(limit)
                
            cursor = await conn.execute(query, params)
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def get_all_users(self) -> List[Dict[str, Any]]:
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            cursor = await conn.execute('SELECT * FROM users')
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def get_file(self, file_id: str) -> Optional[Dict[str, Any]]:
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            cursor = await conn.execute('SELECT * FROM files WHERE id = ?', (file_id,))
            row = await cursor.fetchone()
            if row:
                return dict(row)
            return None

    async def delete_expired_files(self, retention_hours: int = 48) -> int:
        cutoff = (datetime.now(UTC) - timedelta(hours=retention_hours)).isoformat()
        async with self._connect() as conn:
            cursor = await conn.execute(
                '''
                DELETE FROM files
                WHERE (createdAt IS NOT NULL AND createdAt < ?)
                   OR (createdAt IS NULL AND messageId IN (
                       SELECT id FROM messages WHERE serverTimestamp < ?
                   ))
                ''',
                (cutoff, cutoff),
            )
            deleted = cursor.rowcount
            await conn.commit()
            return deleted

    async def get_server_config(self, key: str) -> Optional[str]:
        async with self._connect() as conn:
            cursor = await conn.execute('SELECT value FROM server_config WHERE key = ?', (key,))
            row = await cursor.fetchone()
            return row[0] if row else None

    async def set_server_config(self, key: str, value: str) -> None:
        async with self._connect() as conn:
            await conn.execute(
                'INSERT OR REPLACE INTO server_config (key, value) VALUES (?, ?)',
                (key, value),
            )
            await conn.commit()

    async def upsert_push_subscription(
        self,
        user_alias: str,
        endpoint: str,
        p256dh: str,
        auth: str,
        max_per_user: int = 10,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        async with self._connect() as conn:
            await conn.execute(
                '''
                INSERT INTO push_subscriptions (endpoint, userAlias, p256dh, auth, createdAt)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(endpoint) DO UPDATE SET
                    userAlias = excluded.userAlias,
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    createdAt = excluded.createdAt
                ''',
                (endpoint, user_alias, p256dh, auth, now),
            )
            # Keep at most max_per_user newest subscriptions per user
            await conn.execute(
                '''
                DELETE FROM push_subscriptions
                WHERE userAlias = ? AND endpoint NOT IN (
                    SELECT endpoint FROM push_subscriptions
                    WHERE userAlias = ?
                    ORDER BY createdAt DESC
                    LIMIT ?
                )
                ''',
                (user_alias, user_alias, max_per_user),
            )
            await conn.commit()

    async def delete_push_subscription(self, user_alias: str, endpoint: str) -> bool:
        async with self._connect() as conn:
            cursor = await conn.execute(
                'DELETE FROM push_subscriptions WHERE userAlias = ? AND endpoint = ?',
                (user_alias, endpoint),
            )
            await conn.commit()
            return cursor.rowcount > 0

    async def delete_push_subscription_by_endpoint(self, endpoint: str) -> None:
        async with self._connect() as conn:
            await conn.execute('DELETE FROM push_subscriptions WHERE endpoint = ?', (endpoint,))
            await conn.commit()

    async def get_push_subscriptions(self, user_alias: str) -> List[Dict[str, Any]]:
        async with self._connect() as conn:
            conn.row_factory = aiosqlite.Row
            cursor = await conn.execute(
                'SELECT endpoint, userAlias, p256dh, auth, createdAt FROM push_subscriptions WHERE userAlias = ?',
                (user_alias,),
            )
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def truncate(self):
        async with self._connect() as conn:
            await conn.execute('DELETE FROM push_subscriptions')
            await conn.execute('DELETE FROM users')
            await conn.execute('DELETE FROM messages')
            await conn.execute('DELETE FROM files')
            await conn.commit()

# Global instance
db = Database()
