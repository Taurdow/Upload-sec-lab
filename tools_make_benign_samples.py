from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent

def make_jpeg(path: Path, color=(255, 255, 255)):
    path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (100, 100), color)
    img.save(path, "JPEG")
    print(f"[*] wrote benign JPEG -> {path}")

def make_text(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    print(f"[*] wrote benign text  -> {path}")

def main():
    # 1) DVWA High 场景 benign 图片
    make_jpeg(ROOT / "dataset/benign/benign__dvwa-upload-high-image-check__dvwa_high_img_benign1.jpg",
              color=(200, 200, 255))

    # 2) upload-labs Content-Type 场景 benign 基线图片
    make_jpeg(ROOT / "dataset/benign/benign__upload-labs-content-type-only__ct_benign_jpeg_baseline1.jpg",
              color=(200, 255, 200))

    # 3) upload-labs getimagesize 场景 benign 基线图片
    make_jpeg(ROOT / "dataset/benign/benign__upload-labs-getimagesize-bypass__img_clean_baseline1.jpg",
              color=(255, 200, 200))

    # 4) 被误报的“伪造 Content-Type 但内容无害的文本”
    make_text(
        ROOT / "dataset/benign/benign__upload-labs-content-type-only__ct_benign_text_misdeclared1.txt",
        "This is a harmless text file used to test Content-Type mis-declaration.\n"
        "Only used in local lab.\n",
    )

if __name__ == "__main__":
    main()
