#!/usr/bin/env python3
"""Verify direct fixed-native comparison coverage and completed byte identities."""
import argparse
import importlib.util
import json
from pathlib import Path
spec=importlib.util.spec_from_file_location('compare_native',Path(__file__).with_name('compare_native.py'))
compare=importlib.util.module_from_spec(spec);spec.loader.exec_module(compare)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('result',type=Path);args=parser.parse_args()
    r=json.loads(args.result.read_text())
    if r['failures']: raise ValueError(f"{len(r['failures'])} failed attempts")
    expected={(protocol,pair,version) for protocol in ['native_immediate','native_cc','native_fec_immediate','native_fec_cc'] for pair in range(1,r['pairs']+1) for version in ['baseline','candidate']}
    actual=set()
    for trial in r['trials']:
        key=(trial['protocol'],trial['pair'],trial['version'])
        if key in actual: raise ValueError('duplicate trial')
        actual.add(key)
        checksum=compare.run.udp.expected_checksum('bulk',1,32768,r['bytes'],0)
        for role,record in trial['records'].items():
            if (record['role'],record['protocol'],record['mode'],record['total_bytes'],record['checksum'])!=(role,trial['protocol'],'bulk',r['bytes'],checksum): raise ValueError('invalid completed byte identity')
            if trial['resources'][role]['exit_code']!=0 or min(record['sent_bytes'],record['received_bytes'])<=0: raise ValueError('failed or missing traffic')
        client=trial['records']['client'];throughput=r['bytes']*1e9/client['elapsed_ns']/1048576
        if client['elapsed_ns']<=0 or abs(throughput-trial['throughput_mib_s'])>1e-9: raise ValueError('invalid receiver-complete timing')
    if expected!=actual or compare.summary(r['trials'])!=r['summary']: raise ValueError('coverage or paired summary mismatch')
    print(f"PASS {len(actual)} verified direct transfers and {len(r['summary'])} paired rows")
if __name__=='__main__':main()
