import argparse
import os
import re
import chromadb
from sentence_transformers import SentenceTransformer
from tqdm import tqdm

DOCS_DIR = "RAG_docs"
ANDROID_DOCS_DIR = os.path.join("RAG_docs", "android")
DB_DIR = "vector_db"
COLLECTION_NAME = "security_docs"
ANDROID_COLLECTION_NAME = "security_docs_android"
MODEL_NAME = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models", "cerise-embed-v1")

PLATFORM_INDEX_SPECS = {
    "linux": (DOCS_DIR, COLLECTION_NAME),
    "android": (ANDROID_DOCS_DIR, ANDROID_COLLECTION_NAME),
}

DOCUMENT_PREFIX = "search_document: "

SECTION_HEADERS = [
    "Script Objective",
    "Anomaly Patterns",
    "Normal Patterns (Common False Positives)",
    "Base Criticality Level",
    "Suggested Correlation",
]
_SECTION_SPLIT_RE = re.compile(
    r'(?=^(?:' + '|'.join(re.escape(h) for h in SECTION_HEADERS) + r')$)',
    re.MULTILINE,
)


def chunk_document(content):
    title, _, body = content.strip().partition("\n")
    raw_sections = _SECTION_SPLIT_RE.split(body)

    chunks = []
    for raw in raw_sections:
        raw = raw.strip()
        if not raw:
            continue
        heading, _, _ = raw.partition("\n")
        chunks.append({"text": f"{title}\n\n{raw}", "section": heading.strip()})
    return chunks


def create_or_update_index(docs_dir=DOCS_DIR, collection_name=COLLECTION_NAME, model=None, client=None):
    if not os.path.exists(docs_dir):
        print(f"Error: Document directory '{docs_dir}' not found.")
        return

    if model is None:
        print("Initializing the indexer...")
        print(f"Loading embedding model '{MODEL_NAME}'. This may take a while on the first run...")
        model = SentenceTransformer(MODEL_NAME, trust_remote_code=True)

    if client is None:
        client = chromadb.PersistentClient(path=DB_DIR)

    collection = client.get_or_create_collection(
        name=collection_name,
        metadata={"hnsw:space": "cosine"},
    )

    print(f"Processing documents from directory: '{docs_dir}'...")

    doc_files = sorted(f for f in os.listdir(docs_dir) if f.endswith(".md"))

    for filename in tqdm(doc_files, desc=f"Indexing {collection_name}"):
        filepath = os.path.join(docs_dir, filename)
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()

        chunks = chunk_document(content)
        if not chunks:
            continue

        ids = [f"{filename}:{i}" for i, _ in enumerate(chunks)]
        documents = [c["text"] for c in chunks]
        metadatas = [{"source": filename, "section": c["section"]} for c in chunks]
        embeddings = model.encode(
            [DOCUMENT_PREFIX + d for d in documents],
            convert_to_numpy=True,
        ).tolist()

        collection.upsert(ids=ids, documents=documents, metadatas=metadatas, embeddings=embeddings)

    print("\nIndexing completed successfully!")
    print(f"Total documents in collection '{collection_name}': {collection.count()}")


def index_platforms(platform="linux"):
    targets = list(PLATFORM_INDEX_SPECS.keys()) if platform == "all" else [platform]
    model = SentenceTransformer(MODEL_NAME, trust_remote_code=True)
    client = chromadb.PersistentClient(path=DB_DIR)
    for target in targets:
        docs_dir, collection_name = PLATFORM_INDEX_SPECS[target]
        create_or_update_index(docs_dir=docs_dir, collection_name=collection_name, model=model, client=client)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", choices=("linux", "android", "all"), default="linux")
    args = parser.parse_args()
    index_platforms(args.platform)
