"""Dependency risk radar: scans of manifests and lockfiles, and look-alike names that a person has checked."""

from alembic import op

revision = "dependency_risk_radar_01"
down_revision = "0001"
TABLES = ("dependency_risk_radar_scans", "dependency_risk_radar_accepted")


def upgrade() -> None:
    op.execute("""
    CREATE TABLE dependency_risk_radar_scans (
        id uuid PRIMARY KEY DEFAULT uuidv7(),
        org_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
        project text NOT NULL,
        status text NOT NULL DEFAULT 'checking' CHECK (status IN ('checking', 'ready', 'failed')),
        files jsonb,  -- only while the scan is waiting
        file_names text[] NOT NULL,
        credentials int NOT NULL,
        error text,
        package_count int,
        levels jsonb,
        report jsonb,
        changes jsonb,
        plan_status text NOT NULL DEFAULT 'none' CHECK (plan_status IN ('none', 'working', 'ready', 'failed')),
        plan_run int NOT NULL DEFAULT 0,
        plan jsonb,
        plan_error text,
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((status = 'checking') = (files IS NOT NULL))
    );
    CREATE INDEX ON dependency_risk_radar_scans (org_id, id DESC);
    CREATE INDEX ON dependency_risk_radar_scans (org_id, project, id DESC);
    CREATE TABLE dependency_risk_radar_accepted (
        id uuid PRIMARY KEY DEFAULT uuidv7(),
        org_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
        ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi')),
        name text NOT NULL,
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (org_id, ecosystem, name)
    );
    """)
    for table in TABLES:
        op.execute(f"""
        ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own_organization ON {table} TO app
            USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
            WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
        """)


def downgrade() -> None:
    op.execute(f"DROP TABLE {', '.join(TABLES)}")
