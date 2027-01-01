from __future__ import annotations

from .models import Finding


def compute_score(findings: list[Finding]) -> int:
    """Скоринг 0..100.

    Находки группируются по имени сигнатуры: первая даёт полный вес,
    остальные того же семейства — только небольшой бонус. Так один
    чит из 10 файлов не превращается в 10 «читов», а связка
    Loader+DLL+следы запуска всё равно заметно повышает балл.
    """
    groups: dict[str, list[int]] = {}
    for f in findings:
        groups.setdefault(f.name, []).append(f.weight)

    total = 0.0
    for weights in groups.values():
        weights.sort(reverse=True)
        contrib = float(weights[0])
        for w in weights[1:]:
            contrib += min(5.0, w * 0.1)
        total += min(contrib, 100.0)
    return max(0, min(100, round(total)))


def verdict(score: int) -> str:
    if score >= 90:
        return "КРИТИЧНО — известная сигнатура чита/спуфера"
    if score >= 60:
        return "ПОДОЗРИТЕЛЬНО — нужна ручная перепроверка стаффом"
    if score >= 30:
        return "НАБЛЮДЕНИЕ — есть контекст-флаги, проверить вручную"
    return "ЧИСТО — значимых признаков не найдено"
