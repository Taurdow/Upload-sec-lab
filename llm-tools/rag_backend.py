from pathlib import Path
from dataclasses import dataclass
from typing import List, Tuple

import yaml
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel


KB_DIR = Path(__file__).resolve().parent.parent / "kb" / "attack-cards"


@dataclass
class AttackCard:
    id: str
    title: str
    content: str  # 用于做检索的文本
    path: Path


class AttackKB:
    def __init__(self, kb_dir: Path = KB_DIR):
        self.kb_dir = kb_dir
        self.cards: List[AttackCard] = []
        self.vectorizer: TfidfVectorizer | None = None
        self.doc_matrix = None  # 稀疏矩阵

    def load_cards(self):
        """从 kb/attack-cards 目录加载所有 YAML 攻击卡。"""
        self.cards.clear()
        for path in sorted(self.kb_dir.glob("*.yaml")):
            with path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            text_parts = [
                data.get("title", ""),
                yaml.dump(data.get("target", {}), allow_unicode=True),
                yaml.dump(data.get("attack_ideas", []), allow_unicode=True),
                yaml.dump(data.get("detection_signals", []), allow_unicode=True),
                yaml.dump(data.get("gateway_focus", {}), allow_unicode=True),
                " ".join(data.get("tags", [])),
            ]
            content = "\n".join(text_parts)

            card = AttackCard(
                id=data.get("id", path.stem),
                title=data.get("title", path.stem),
                content=content,
                path=path,
            )
            self.cards.append(card)

    def build_index(self):
        """用 TF-IDF 建立一个简单的向量索引。"""
        if not self.cards:
            self.load_cards()

        texts = [c.content for c in self.cards]
        self.vectorizer = TfidfVectorizer(
            max_features=4096,  # 足够覆盖十几张卡
            ngram_range=(1, 2),  # 1-2 gram 粗糙捕捉短语
        )
        self.doc_matrix = self.vectorizer.fit_transform(texts)

    def search(self, query: str, top_k: int = 3) -> List[Tuple[AttackCard, float]]:
        """根据 query 返回最相近的 top_k 张攻击卡。"""
        if self.vectorizer is None or self.doc_matrix is None:
            self.build_index()

        q_vec = self.vectorizer.transform([query])
        # 余弦相似度（因为 TF-IDF 已归一化，用线性核即可）
        scores = linear_kernel(q_vec, self.doc_matrix)[0]  # shape: (n_docs,)

        # 按得分从高到低排序
        indices = scores.argsort()[::-1][: min(top_k, len(self.cards))]
        results: List[Tuple[AttackCard, float]] = []
        for idx in indices:
            card = self.cards[int(idx)]
            results.append((card, float(scores[idx])))
        return results


def demo():
    kb = AttackKB()
    kb.build_index()
    query = "DVWA 低安全等级的文件上传，只做扩展名过滤和图片马绕过的场景"
    print(f"Query: {query}\n")
    for card, score in kb.search(query, top_k=5):
        print(f"[{score:.3f}] {card.id} - {card.title}")


if __name__ == "__main__":
    demo()
