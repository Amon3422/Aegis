import os
from dotenv import load_dotenv
import pymupdf4llm
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_ollama import OllamaEmbeddings
from langchain_chroma import Chroma

load_dotenv()

PDF_DIR = "./data"
CHROMA_DIR = "./chroma_db"
CHUNK_SIZE = 1000 # 1000 character -> 150 ~ 250 word
CHUNK_OVERLAP = 150 # Take 15% of previous chunk

# Input is pdf_dir, output is docs list
"""
Check each file in pdf_dir, if file end with .pdf, using PyPDF Loader to change
raw data to plaintext that AI can understand
"""

def load_documents(pdf_dir: str) -> list:
    """Load all PDF documents using pymupdf4llm for Markdown-aware parsing.
    
    pymupdf4llm preserves table structure as Markdown, yielding better
    embeddings for tabular data (employee directories, structured lists).
    """
    docs = []
    for filename in os.listdir(pdf_dir):
        if filename.endswith(".pdf"):
            path = os.path.join(pdf_dir, filename)
            md_text = pymupdf4llm.to_markdown(path)
            doc = Document(
                page_content=md_text,
                metadata={"source": path}
            )
            docs.append(doc)
            print(f"📄 Read: {filename} ({len(md_text)} chars as Markdown)")
    return docs

"""
Split text into small chunk, based on chunk_size and chunk_overlap
Using separators as recursive to keep most relevant text together
"""
def split_documents(docs: list) -> list:
    splitter = RecursiveCharacterTextSplitter(
        chunk_size=CHUNK_SIZE,
        chunk_overlap=CHUNK_OVERLAP,
        separators=["\n\n", "\n", "|", ".", " ", ""],
    )
    chunks = splitter.split_documents(docs)
    print(f"✂️ Split into {len(chunks)} chunks")
    return chunks

"""
Embedding chunks into chromaDB, using model nomic-embed-text:v1.5 
Data will be saved at ./chroma_db
"""
def build_vectorstore(chunks: list) -> Chroma:
    embeddings = OllamaEmbeddings(model="nomic-embed-text:v1.5")

    vector_store = Chroma(
        collection_name="aegis_collection",
        embedding_function=embeddings,
        persist_directory="./chroma_db"
    )

    vector_store.add_documents(documents=chunks)

    print(f"✅ Saved {len(chunks)} chunks into ChromaDB at {CHROMA_DIR}")
    return vector_store


if __name__ == "__main__":
    print("=== Starting Data Ingestion Pipeline ===")
    documents = load_documents(PDF_DIR)
    if not documents:
        print("❌ Can't find any PDF files in data/")
        exit(1)
    chunks = split_documents(documents)
    build_vectorstore(chunks)
    print("=== Pipeline complete ===")