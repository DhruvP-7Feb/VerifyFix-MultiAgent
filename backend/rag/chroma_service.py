import os
import logging
import chromadb
from chromadb.config import Settings
import google.generativeai as genai
from typing import List, Dict, Optional
from rag.cwe_fetcher import CWEFetcher

logger = logging.getLogger(__name__)

class ChromaService:
    """
    Manages the ChromaDB vector store and Gemini embeddings for Threat Intelligence.
    """
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ChromaService, cls).__new__(cls)
            cls._instance._initialize()
        return cls._instance

    def _initialize(self):
        # Configure Gemini API
        self.api_key = os.getenv("GEMINI_API_KEY")
        if self.api_key:
            genai.configure(api_key=self.api_key)
            self.use_gemini = True
        else:
            self.use_gemini = False
            logger.warning("No GEMINI_API_KEY found. ChromaDB will fall back to default local sentence-transformers.")

        # Initialize ChromaDB persistent client with separate collections per embedding space
        # so Gemini (3072-dim) and local fallback (384-dim) never collide or wipe each other.
        self.client = None
        self.collection = None
        self.collection_name = (
            "threat_intelligence_gemini" if self.use_gemini else "threat_intelligence_local"
        )
        db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "chroma_data")
        os.makedirs(db_path, exist_ok=True)

        self.client = chromadb.PersistentClient(path=db_path, settings=Settings(allow_reset=True))

        # Get or create persistent collection (do not wipe cached embeddings on startup)
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"}
        )
        logger.info(f"ChromaService initialized. Collection: {self.collection_name}. Gemini Embeddings: {self.use_gemini}")

    def reset_collection(self):
        """Explicitly delete and recreate the collection (e.g. after switching embedding models)."""
        try:
            self.client.delete_collection(name=self.collection_name)
        except Exception:
            pass
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"}
        )

    def _get_embedding(self, text: str) -> List[float]:
        """Generate embedding using Gemini API if available, else return None (let Chroma use default)"""
        if not self.use_gemini:
            return None # Chroma will use its default embedding function
            
        try:
            result = genai.embed_content(
                model="models/gemini-embedding-2",
                content=text,
                task_type="retrieval_document",
            )
            return result['embedding']
        except Exception as e:
            logger.error(f"Gemini embedding failed: {e}. Falling back to default.")
            return None

    def index_cwe(self, cwe_id: str) -> bool:
        """
        Fetch CWE details online and index them into ChromaDB.
        Returns True if successful, False otherwise.
        """
        if getattr(self, "collection", None) is None:
            logger.warning(f"ChromaDB collection unavailable; cannot index {cwe_id}.")
            return False

        # Check if it already exists
        existing = self.collection.get(ids=[cwe_id])
        if existing and existing['ids']:
            logger.info(f"{cwe_id} already indexed in ChromaDB.")
            return True

        # Fetch from MITRE
        cwe_data = CWEFetcher.fetch_cwe_details(cwe_id)
        if not cwe_data:
            logger.warning(f"Could not index {cwe_id}: Fetch failed or no data.")
            return False

        # Generate embedding
        context = cwe_data["context"]
        embedding = self._get_embedding(context)
        
        # Add to ChromaDB
        try:
            if embedding:
                self.collection.add(
                    documents=[context],
                    metadatas=[{"cwe_id": cwe_id, "title": cwe_data["title"]}],
                    ids=[cwe_id],
                    embeddings=[embedding]
                )
            else:
                # Use default embedding function
                self.collection.add(
                    documents=[context],
                    metadatas=[{"cwe_id": cwe_id, "title": cwe_data["title"]}],
                    ids=[cwe_id]
                )
            logger.info(f"Successfully indexed {cwe_id} into ChromaDB.")
            return True
        except Exception as e:
            logger.error(f"Failed to insert {cwe_id} into ChromaDB: {e}")
            return False

    def query_cwe(self, query_text: str, n_results: int = 3) -> List[Dict]:
        """
        Search the vector database for relevant threat intelligence context.
        """
        if getattr(self, "collection", None) is None:
            logger.warning("ChromaDB collection unavailable; returning empty RAG results.")
            return []

        try:
            embedding = self._get_embedding(query_text)
            
            if embedding:
                results = self.collection.query(
                    query_embeddings=[embedding],
                    n_results=n_results
                )
            else:
                results = self.collection.query(
                    query_texts=[query_text],
                    n_results=n_results
                )
                
            if not results['documents'] or not results['documents'][0]:
                return []
                
            # Format results
            formatted_results = []
            for i in range(len(results['ids'][0])):
                formatted_results.append({
                    "cwe_id": results['ids'][0][i],
                    "title": results['metadatas'][0][i].get("title", ""),
                    "context": results['documents'][0][i],
                    "distance": results['distances'][0][i] if 'distances' in results and results['distances'] else 0.0
                })
                
            return formatted_results
            
        except Exception as e:
            logger.error(f"Error querying ChromaDB: {e}")
            return []
