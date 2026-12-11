#!/usr/bin/env python3
"""Path adapter for the byte-exact published arithmetic script, no candidate edits."""
from pathlib import Path
import importlib.util, os
p=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('frozen_digest_radix_screen',p/'digest_radix_screen.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
m.BILL=p/'baseline_bill.py'
m.SOURCE=Path(os.environ['YUKON_BILL_SOURCE'])
m.main()
