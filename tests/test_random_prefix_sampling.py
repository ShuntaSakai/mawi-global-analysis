from ipaddress import IPv4Network

import pytest

from mawi_global_analysis.random_prefix_selection import sampling


def candidates(count=40):
    return [IPv4Network(f'10.0.{i}.0/24') for i in range(count)]


def test_rank_is_reproducible_and_input_order_independent():
    population = candidates()
    selected = sampling.select_prefixes(population)
    assert selected == sampling.select_prefixes(reversed(population))
    assert len(selected) == len(set(selected)) == 30


def test_all_candidates_selected_when_population_is_exactly_30():
    population = candidates(30)
    assert set(sampling.select_prefixes(population)) == set(population)


@pytest.mark.parametrize('count', [0, 29])
def test_insufficient_population(count):
    with pytest.raises(ValueError, match=f'need 30, found {count}'):
        sampling.select_prefixes(candidates(count))


def test_hash_bytes_golden():
    # Golden value from an independent SHA-256 calculation.
    assert sampling.score_prefix(IPv4Network('192.0.2.0/24')).hex() == (
        'd3f81cfdce806ad4c5c30a2cd4fa304469c169c7eef3693cda8d8351c35718b1'
    )


@pytest.mark.parametrize('seed', [-1, True, 1.5, '1', 2**64, 9, 20260408.0])
def test_invalid_seed(seed):
    with pytest.raises(ValueError, match='20260408'):
        sampling.select_prefixes(candidates(), seed=seed)


def test_duplicates_and_non24_rejected():
    for values in [[*candidates(), candidates()[0]], [IPv4Network('192.0.2.0/25')]]:
        with pytest.raises(ValueError):
            sampling.select_prefixes(values)


def test_tie_break_and_set_hash_order(monkeypatch):
    monkeypatch.setattr(sampling, 'score_prefix', lambda prefix, seed: b'0' * 32)
    assert sampling.select_prefixes(reversed(candidates())) == tuple(candidates()[:30])
    assert sampling.prefix_hash(candidates()) == sampling.prefix_hash(reversed(candidates()))
    assert sampling.prefix_hash(candidates(), ranked=True) != sampling.prefix_hash(reversed(candidates()), ranked=True)
