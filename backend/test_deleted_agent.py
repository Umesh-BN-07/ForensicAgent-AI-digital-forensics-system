from agents.deleted_files_agent import DeletedFilesAgent

agent = DeletedFilesAgent()
files = agent.scan()

print("Total files:", len(files))

for item in files[:10]:
    print("Original path:", repr(item.get("original_path")))
    print("Metadata version:", item.get("metadata_version"))
    print("Data file:", item.get("data_file"))
    print("-" * 50)