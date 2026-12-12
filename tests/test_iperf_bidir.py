#!/usr/bin/env python3
"""iperf3 --bidir parsing across 3.9 (Ubuntu 22.04, no *_bidir_reverse sums) and 3.16. Real captured JSON."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))
import bench

FIXTURE = json.loads('{"iperf39":{"end":{"streams":[{"sender":{"seconds":3.019317,"bytes":18821092,"bits_per_second":49868475.55258358,"retransmits":711,"sender":true},"receiver":{"seconds":3.019317,"bytes":17170432,"bits_per_second":44231318.56631794,"sender":true}},{"sender":{"seconds":3.019317,"bytes":20130000,"bits_per_second":53336565.8524759,"retransmits":677,"sender":true},"receiver":{"seconds":3.019317,"bytes":18350080,"bits_per_second":47270111.44491993,"sender":true}},{"sender":{"seconds":3.019317,"bytes":76021760,"bits_per_second":201427700.37064674,"retransmits":5692,"sender":false},"receiver":{"seconds":3.019317,"bytes":68943872,"bits_per_second":177600561.57162774,"sender":false}},{"sender":{"seconds":3.019317,"bytes":104988672,"bits_per_second":278178599.99463457,"retransmits":4313,"sender":false},"receiver":{"seconds":3.019317,"bytes":68943872,"bits_per_second":177600561.57162774,"sender":false}}],"sum_sent":{"start":0,"end":3.019317,"seconds":3.019317,"bytes":181010432,"bits_per_second":479606300.3652813,"retransmits":10005,"sender":false},"sum_received":{"start":0,"end":3.10557,"seconds":3.10557,"bytes":137887744,"bits_per_second":355201123.1432555,"sender":false},"sender_tcp_congestion":"bbr","receiver_tcp_congestion":"bbr"},"intervals":[{"streams":[{"bytes":1389788,"bits_per_second":10999901.034465425,"omitted":false,"sender":true},{"bytes":2031436,"bits_per_second":16078277.623636246,"omitted":false,"sender":true},{"bytes":6553600,"bits_per_second":51869903.34472423,"omitted":false,"sender":false},{"bytes":6553600,"bits_per_second":51869848.28765266,"omitted":false,"sender":false}],"sum":{"start":0,"end":1.010764,"seconds":1.0107640027999878,"bytes":13107200,"bits_per_second":103740932.3140977,"omitted":false,"sender":false}},{"streams":[{"bytes":3216328,"bits_per_second":24778319.926891576,"omitted":false,"sender":true},{"bytes":4546804,"bits_per_second":35028194.934369355,"omitted":false,"sender":true},{"bytes":23199744,"bits_per_second":178728873.12922788,"omitted":false,"sender":false},{"bytes":23199744,"bits_per_second":178728873.12922788,"omitted":false,"sender":false}],"sum":{"start":1.010764,"end":2.049197,"seconds":1.0384329557418823,"bytes":46399488,"bits_per_second":357457746.25845575,"omitted":false,"sender":false}},{"streams":[{"bytes":14214976,"bits_per_second":117222412.18016636,"omitted":false,"sender":true},{"bytes":13551760,"bits_per_second":111752346.10721387,"omitted":false,"sender":true},{"bytes":39190528,"bits_per_second":323177865.8083664,"omitted":false,"sender":false},{"bytes":39190528,"bits_per_second":323177210.5610076,"omitted":false,"sender":false}],"sum":{"start":2.049197,"end":3.019317,"seconds":0.9701200127601624,"bytes":78381056,"bits_per_second":646361728.1906562,"omitted":false,"sender":false}}]},"iperf316":{"end":{"streams":[{"sender":{"seconds":2.012584,"bytes":2371616768,"bits_per_second":9427151435.16991,"retransmits":3,"sender":true},"receiver":{"seconds":2.012584,"bytes":2371747840,"bits_per_second":9427485074.211576,"sender":true}},{"sender":{"seconds":2.012584,"bytes":2968780800,"bits_per_second":11800872112.6671,"retransmits":2,"sender":true},"receiver":{"seconds":2.012584,"bytes":2968780800,"bits_per_second":11800637575.62267,"sender":true}},{"sender":{"seconds":2.012584,"bytes":2378170368,"bits_per_second":9453201925.48485,"retransmits":4,"sender":false},"receiver":{"seconds":2.012584,"bytes":2374500352,"bits_per_second":9438426062.692286,"sender":false}},{"sender":{"seconds":2.012584,"bytes":2327445504,"bits_per_second":9251571130.447226,"retransmits":0,"sender":false},"receiver":{"seconds":2.012584,"bytes":2325086208,"bits_per_second":9242009269.49097,"sender":false}}],"sum_sent":{"start":0,"end":2.012584,"seconds":2.012584,"bytes":5340397568,"bits_per_second":21228023547.83701,"retransmits":5,"sender":true},"sum_received":{"start":0,"end":2.012624,"seconds":2.012624,"bytes":5340528640,"bits_per_second":21228122649.834244,"sender":true},"sum_sent_bidir_reverse":{"start":0,"end":2.012584,"seconds":2.012584,"bytes":4705615872,"bits_per_second":18704773055.932076,"retransmits":4,"sender":false},"sum_received_bidir_reverse":{"start":0,"end":2.012624,"seconds":2.012624,"bytes":4699586560,"bits_per_second":18680435332.183258,"sender":false},"sender_tcp_congestion":"bbr","receiver_tcp_congestion":"bbr"},"intervals":[{"streams":[{"bytes":1036910592,"bits_per_second":8187334531.564513,"omitted":false,"sender":true},{"bytes":1157234688,"bits_per_second":9137346900.59848,"omitted":false,"sender":true},{"bytes":1081344000,"bits_per_second":8537897682.22725,"omitted":false,"sender":false},{"bytes":1254883328,"bits_per_second":9908082246.50958,"omitted":false,"sender":false}],"sum":{"start":0,"end":1.013185,"seconds":1.0131850242614746,"bytes":2194145280,"bits_per_second":17324735186.245728,"retransmits":4,"omitted":false,"sender":true},"sum_bidir_reverse":{"start":0,"end":1.013185,"seconds":1.0131850242614746,"bytes":2336227328,"bits_per_second":18446599758.640614,"omitted":false,"sender":false}},{"streams":[{"bytes":1334706176,"bits_per_second":10684070466.327673,"omitted":false,"sender":true},{"bytes":1811546112,"bits_per_second":14501141900.4299,"omitted":false,"sender":true},{"bytes":1293156352,"bits_per_second":10351782529.596481,"omitted":false,"sender":false},{"bytes":1070202880,"bits_per_second":8567037305.18839,"omitted":false,"sender":false}],"sum":{"start":1.013185,"end":2.012584,"seconds":0.9993990063667297,"bytes":3146252288,"bits_per_second":25185154421.460224,"retransmits":1,"omitted":false,"sender":true},"sum_bidir_reverse":{"start":1.013185,"end":2.012584,"seconds":0.9993990063667297,"bytes":2363359232,"bits_per_second":18918243599.95623,"omitted":false,"sender":false}}]}}')


def test_both_versions_split_directions():
    for ver, doc in FIXTURE.items():
        up, down = bench.iperf_result(doc), bench.iperf_result(doc, reverse=True)
        assert up['mbps'] > 0 and down['mbps'] > 0, ver
        assert up['interval_mbps'] and down['interval_mbps'], ver
        assert up['bytes_received'] != down['bytes_received'], ver  # not the same mixed sum twice


def test_reject_short_receiver_sample():
    import copy
    for doc in FIXTURE.values():
        for reverse in (False, True):
            bench.iperf_result(doc, reverse=reverse)
            short = copy.deepcopy(doc)
            end = short['end']
            for key, sample in end.items():
                if key.startswith('sum_received'):
                    sample.update(seconds=.0001, bytes=2752512, bits_per_second=275251200000)
            for stream in end['streams']:
                stream['receiver']['seconds'] = .0001
            try:
                bench.iperf_result(short, reverse=reverse)
            except ValueError as exc:
                assert 'receiver duration' in str(exc), exc
            else:
                raise AssertionError('short receiver sample accepted')


if __name__ == '__main__':
    test_reject_short_receiver_sample()
    test_both_versions_split_directions()
    print('ok')
