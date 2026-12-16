"""Actual sibling loader/CLI, without changing or installing into that repo."""
import json
import os
from pathlib import Path
import subprocess
import sys
import struct
from ipaddress import IPv4Address

import pytest
from test_aguri_two_stage_c import compiled_two
from mawi_global_analysis.aguri_two_stage.stage import run_two_stage
from mawi_global_analysis.config import load_config
from mawi_global_analysis.flow_stage import run_flow_stage
from mawi_global_analysis.models import InputContext
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.ranked_prefix_selection.run import run_ranked_selections

SIBLING=Path(__file__).resolve().parents[2]/'mawi-protocol-analysis'


@pytest.fixture(scope='module')
def source_runs(tmp_path_factory, compiled_two):
    root = tmp_path_factory.mktemp('ranked-sources')
    rows = []
    for i in range(18):
        for j in range(10):
            rows.append(dict(src_ip=f'10.{i}.0.1', dst_ip=f'10.{i}.0.1', src_port=1000+j,
                             packet_count=1000 if i < 15 else 1,
                             byte_count=60000 if i < 15 else 60,
                             frame_byte_count=60000 if i < 15 else 60))
    for i in range(40):
        rows.append(dict(src_ip=f'172.16.{i}.1', dst_ip=f'172.16.{i}.2'))
    pcap = root/'synthetic.pcap'
    with pcap.open('wb') as stream:
        stream.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for row in rows:
            n=row.get('packet_count',2)
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,0,64,6,0,
                IPv4Address(row['src_ip']).packed,IPv4Address(row['dst_ip']).packed)
            tcp=struct.pack('!HHIIBBHHH',row.get('src_port',1000),80,0,0,0x50,0x10,0,0,0)
            frame=b'\0'*12+b'\x08\x00'+ip+tcp+b'\0'*6
            for j in range(n):
                stream.write(struct.pack('<IIII',1775624400+(j==n-1),0,60,60)+frame)
    cfg = load_config(Path(__file__).resolve().parents[1] / 'configs/baseline.yaml'); capture = sha256_file(pcap)
    # Extract the actual canonical fixture from these bytes, rather than merely
    # assigning a PCAP checksum to handcrafted canonical rows.
    ctx = InputContext(dataset_id='fixture',path=pcap,sha256=capture,size_bytes=pcap.stat().st_size)
    with pytest.MonkeyPatch.context() as mp:
        mp.chdir(root)
        flows = run_flow_stage(ctx,cfg)
    for mode in ('flow', 'packet'):
        run_two_stage(root, 'fixture', mode, flows, compiled_two[0], mode=mode, chunksize=31)
    return root, flows


def test_actual_downstream_reads_all_four_ledgers(source_runs, tmp_path):
    if not (SIBLING/'src/mawi_protocol_analysis/prefixes.py').is_file():
        pytest.skip('actual sibling repository unavailable; compatibility not verified here')
    root,flows=source_runs
    assert (root/'synthetic.pcap').is_file(), 'synthetic source PCAP must bind actual bytes'
    ranked = run_ranked_selections(root, 'fixture', {'flow': 'top-flow', 'packet': 'top-packet'}, flows)
    env={**os.environ,'PYTHONPATH':str(SIBLING/'src'),'PYTHONDONTWRITEBYTECODE':'1'}
    for mode,count,manifest in [
            *((f'top-{mode}', 30, path) for mode, path in ranked.items()),
            ('flow', 18, root/'results/fixture/flow/run_manifest.json'),
            ('packet', 15, root/'results/fixture/packet/run_manifest.json')]:
        source=json.loads(manifest.read_text()); ledger=source['artifacts']['prefixes']['path']
        code='from pathlib import Path; from mawi_protocol_analysis.prefixes import load_prefixes; import sys; s=load_prefixes(Path(sys.argv[1]),int(sys.argv[2])); print(len(s.networks))'
        load=subprocess.run([sys.executable,'-c',code,ledger,str(count)],env=env,capture_output=True,text=True)
        assert load.returncode==0,load.stderr
        assert int(load.stdout)==count
        if mode.startswith('top-'):
            assert all(prefix.endswith('/24') for prefix in source['selection']['prefixes'])
        result=subprocess.run([sys.executable,'-m','mawi_protocol_analysis',str(root/'synthetic.pcap'),
            '--prefixes',ledger,'--selection-manifest',str(manifest),'--expected-prefix-count',str(count),
            '--output-root',str(tmp_path/mode)],env=env,capture_output=True,text=True)
        assert result.returncode==0,result.stderr
    ranked_path = ranked['flow']
    # Downstream must refuse a different PCAP, even with the same valid ledger.
    changed=tmp_path/'changed.pcap'; raw=(root/'synthetic.pcap').read_bytes(); changed.write_bytes(raw[:24])
    result=subprocess.run([sys.executable,'-m','mawi_protocol_analysis',str(changed),'--prefixes',
        str(ranked_path.parent/'prefixes.csv'),'--selection-manifest',str(ranked_path),'--expected-prefix-count','30','--output-root',str(tmp_path/'wrong')],env=env,capture_output=True,text=True)
    assert result.returncode!=0 and 'SHA-256' in result.stderr
