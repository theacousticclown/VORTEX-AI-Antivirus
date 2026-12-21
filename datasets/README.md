# Training data

Place a labelled feature CSV here for local training. The CSV must contain these columns:

file_size,entropy,is_pe,section_count,import_count,export_count,resource_count,has_debug,has_tls,suspicious_import_count,label

Use label 0 for benign and 1 for malicious. Build the features from a legally obtained, appropriately licensed and safely handled dataset. Do not commit malware binaries or sensitive samples to this repository.

Train with:

    python train_model.py --dataset datasets/your_features.csv

The trained model is written to models/vortex_rf.joblib. The model is not included because no validated labelled dataset was supplied. Evaluate false-positive and false-negative rates on a held-out dataset before relying on predictions.
