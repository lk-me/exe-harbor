"""Verify narrowly scoped installer-user selection in isolated Wine."""
import argparse,subprocess
p=argparse.ArgumentParser();p.add_argument('--wine',required=True);p.add_argument('--probe',required=True);p.add_argument('--fixtures',required=True);a=p.parse_args()
for i in range(8):
 r=subprocess.run([a.wine,a.probe,'--drive-wizard-with-license',a.fixtures+'\\scope'+str(i)+'.exe'],capture_output=True,text=True,timeout=25)
 clicked='wizard action=install' in r.stdout
 assert (r.returncode==0 and clicked) if i==0 else (r.returncode!=0 and not clicked),(i,r.returncode,r.stdout,r.stderr)
 print('case',i,'exit',r.returncode,'clicked',clicked,flush=True)
