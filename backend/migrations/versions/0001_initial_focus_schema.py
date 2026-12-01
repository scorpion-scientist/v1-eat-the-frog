"""initial focus schema"""

from alembic import op
import sqlalchemy as sa


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'accounts',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('auth_subject', sa.String(length=512), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('auth_subject'),
    )
    op.create_table(
        'pairing_rate_windows',
        sa.Column('scope', sa.String(length=96), nullable=False),
        sa.Column('window', sa.BigInteger(), nullable=False),
        sa.Column('count', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('scope', 'window'),
    )
    op.create_table(
        'devices',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('account_id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('platform', sa.String(length=8), nullable=False),
        sa.Column('credential_hash', sa.String(length=64), nullable=False),
        sa.Column('revoked_at', sa.BigInteger(), nullable=True),
        sa.Column('last_seen', sa.BigInteger(), nullable=True),
        sa.Column('health', sa.JSON(), nullable=True),
        sa.Column('policy_version', sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(['account_id'], ['accounts.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('credential_hash'),
    )
    op.create_index(op.f('ix_devices_account_id'), 'devices', ['account_id'], unique=False)
    op.create_table(
        'idempotency_keys',
        sa.Column('account_id', sa.String(length=36), nullable=False),
        sa.Column('key', sa.String(length=128), nullable=False),
        sa.Column('operation', sa.String(length=16), nullable=False),
        sa.Column('request_hash', sa.String(length=64), nullable=False),
        sa.Column('response', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['account_id'], ['accounts.id']),
        sa.PrimaryKeyConstraint('account_id', 'key', 'operation'),
    )
    op.create_table(
        'pairing_tokens',
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('account_id', sa.String(length=36), nullable=False),
        sa.Column('expires_at', sa.BigInteger(), nullable=False),
        sa.Column('consumed_at', sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(['account_id'], ['accounts.id']),
        sa.PrimaryKeyConstraint('token_hash'),
    )
    op.create_index(op.f('ix_pairing_tokens_account_id'), 'pairing_tokens', ['account_id'], unique=False)
    op.create_table(
        'sessions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('account_id', sa.String(length=36), nullable=False),
        sa.Column('starts_at', sa.BigInteger(), nullable=False),
        sa.Column('expires_at', sa.BigInteger(), nullable=False),
        sa.Column('state', sa.String(length=8), nullable=False),
        sa.ForeignKeyConstraint(['account_id'], ['accounts.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    # The database also enforces the single active session invariant.
    op.create_index(
        'one_active_session', 'sessions', ['account_id'], unique=True,
        postgresql_where=sa.text("state = 'ACTIVE'"),
        sqlite_where=sa.text("state = 'ACTIVE'"),
    )
    op.create_table(
        'deliveries',
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.Column('policy_version', sa.BigInteger(), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=False),
        sa.Column('applied_at', sa.BigInteger(), nullable=True),
        sa.Column('status', sa.String(length=8), nullable=False),
        sa.Column('errors', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.id']),
        sa.PrimaryKeyConstraint('device_id', 'policy_version'),
    )
    op.create_table(
        'device_policies',
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.Column('policy_version', sa.BigInteger(), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=True),
        sa.Column('state', sa.String(length=8), nullable=False),
        sa.Column('issued_at', sa.BigInteger(), nullable=False),
        sa.Column('expires_at', sa.BigInteger(), nullable=True),
        sa.Column('rules', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.id']),
        sa.PrimaryKeyConstraint('device_id'),
    )
    op.create_table(
        'rules',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=36), nullable=False),
        sa.Column('type', sa.String(length=16), nullable=False),
        sa.Column('value', sa.String(length=253), nullable=False),
        sa.Column('matching_mode', sa.String(length=24), nullable=False),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_rules_session_id'), 'rules', ['session_id'], unique=False)
    op.create_table(
        'session_devices',
        sa.Column('session_id', sa.String(length=36), nullable=False),
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.id']),
        sa.PrimaryKeyConstraint('session_id', 'device_id'),
    )


def downgrade():
    op.drop_table('session_devices')
    op.drop_index(op.f('ix_rules_session_id'), table_name='rules')
    op.drop_table('rules')
    op.drop_table('device_policies')
    op.drop_table('deliveries')
    op.drop_index('one_active_session', table_name='sessions')
    op.drop_table('sessions')
    op.drop_index(op.f('ix_pairing_tokens_account_id'), table_name='pairing_tokens')
    op.drop_table('pairing_tokens')
    op.drop_table('idempotency_keys')
    op.drop_index(op.f('ix_devices_account_id'), table_name='devices')
    op.drop_table('devices')
    op.drop_table('pairing_rate_windows')
    op.drop_table('accounts')
