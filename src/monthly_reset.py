#!/usr/bin/env python3
import argparse
import json
import os
import sqlite3
import time


DB = os.environ.get("SUI_DB_FILE", "/usr/local/s-ui/db/s-ui.db")
GROUP = os.environ.get("MONTHLY_GROUP", "monthly-1000gb")
LIMIT_BYTES = int(os.environ.get("MONTHLY_LIMIT_GIB", "1000")) * 1024**3


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--db", default=DB)
    args = parser.parse_args()

    conn = sqlite3.connect(args.db, timeout=60)
    rows = conn.execute(
        """
        SELECT id,remark,enable,volume,expiry,up,down,
               auto_reset,reset_days,next_reset
        FROM clients WHERE [group]=? ORDER BY id
        """,
        (GROUP,),
    ).fetchall()
    if not rows:
        raise RuntimeError("monthly-1000gb group is empty")
    total_clients = conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
    if len(rows) != total_clients:
        raise RuntimeError("not all clients are in monthly-1000gb group")
    if any(row[3] != LIMIT_BYTES or row[4] != 0 for row in rows):
        raise RuntimeError("monthly clients must have the configured monthly quota and no expiry")
    if any(row[7] or row[8] != 0 or row[9] != 0 for row in rows):
        raise RuntimeError("native rolling reset must remain disabled")

    if args.check:
        print(f"monthly_reset_check=ok clients={len(rows)}")
        conn.close()
        return

    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            """
            UPDATE clients
            SET total_up=total_up+up,
                total_down=total_down+down,
                up=0,
                down=0,
                enable=1
            WHERE [group]=?
            """,
            (GROUP,),
        )
        conn.execute(
            """
            INSERT INTO changes(date_time,actor,key,action,obj)
            VALUES (?, 'CalendarMonthReset', 'clients', 'reset', ?)
            """,
            (now, sqlite3.Binary(json.dumps(GROUP).encode("utf-8"))),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print(f"monthly_reset=ok clients={len(rows)}")


if __name__ == "__main__":
    main()
