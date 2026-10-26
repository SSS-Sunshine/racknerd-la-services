import importlib.util
from pathlib import Path
import sqlite3
import sys
import tempfile
from unittest.mock import patch
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reset',ROOT/'src/monthly_reset.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class MonthlyTests(unittest.TestCase):
 def test_rollover_preserves_totals_and_reenables_quota_user(self):
  with tempfile.TemporaryDirectory() as d:
   path=str(Path(d)/'test.db');c=sqlite3.connect(path)
   c.execute('CREATE TABLE clients(id,remark,enable,volume,expiry,up,down,auto_reset,reset_days,next_reset,[group],total_up,total_down)')
   c.execute('CREATE TABLE changes(date_time,actor,key,action,obj)')
   c.execute('INSERT INTO clients VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(1,'synthetic',0,m.LIMIT_BYTES,0,10,20,0,0,0,m.GROUP,100,200));c.commit();c.close()
   with patch.object(sys,'argv',['reset','--db',path]):m.main()
   c=sqlite3.connect(path)
   self.assertEqual(c.execute('SELECT enable,up,down,total_up,total_down FROM clients').fetchone(),(1,0,0,110,220))
   self.assertEqual(c.execute('SELECT typeof(obj) FROM changes').fetchone()[0],'blob');c.close()

if __name__=='__main__':unittest.main()
