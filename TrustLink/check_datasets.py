
import pandas as pd
import os
import sys


def check_dataset(file_path):
    """
    Validate and analyze a dataset file

    Args:
        file_path: Path to CSV dataset file

    Returns:
        dict: Dataset metadata or None if invalid
    """
    if not os.path.exists(file_path):
        print(f"File not found: {file_path}")
        return None

    try:
        print(f"\n{'=' * 70}")
        print(f"File: {file_path}")
        print(f"{'=' * 70}")

        # Read CSV file
        df = pd.read_csv(file_path)

        # Basic information
        print(f"Rows: {len(df):,}")
        print(f"Columns: {len(df.columns)}")
        print(f"File size: {os.path.getsize(file_path) / (1024 * 1024):.2f} MB")

        print(f"\nColumn names:")
        for i, col in enumerate(df.columns, 1):
            print(f"   {i}. {col}")

        # Display first 3 rows
        print(f"\nFirst 3 rows:")
        print(df.head(3).to_string())

        # Check for label column
        possible_label_cols = [
            'label', 'Label', 'LABEL',
            'class', 'Class', 'CLASS',
            'target', 'Target', 'TARGET',
            'phishing', 'Phishing', 'PHISHING',
            'status', 'Status', 'STATUS'
        ]

        label_col = None
        for col in possible_label_cols:
            if col in df.columns:
                label_col = col
                break

        if label_col:
            print(f"\nLabel column found: '{label_col}'")
            print(f"Label distribution:")

            label_counts = df[label_col].value_counts()
            print(label_counts)

            # Calculate percentages
            total = len(df)
            for label, count in label_counts.items():
                percentage = (count / total) * 100
                print(f"   {label}: {count:,} ({percentage:.1f}%)")
        else:
            print(f"\nWarning: No label column found")

        # Check for URL column
        possible_url_cols = ['url', 'URL', 'link', 'Link', 'website', 'Website']
        url_col = None

        for col in possible_url_cols:
            if col in df.columns:
                url_col = col
                break

        if url_col:
            print(f"\nURL column found: '{url_col}'")

            # Display examples
            print(f"\nSample URLs:")
            for i, url in enumerate(df[url_col].head(3), 1):
                print(f"   {i}. {url}")
        else:
            print(f"\nWarning: No URL column found")

        # Check for missing values
        missing = df.isnull().sum()
        if missing.any():
            print(f"\nMissing values:")
            for col, count in missing[missing > 0].items():
                percentage = (count / len(df)) * 100
                print(f"   {col}: {count} ({percentage:.1f}%)")
        else:
            print(f"\nNo missing values")

        # Check for duplicates
        duplicates = df.duplicated().sum()
        if duplicates > 0:
            print(f"\nDuplicate rows: {duplicates:,}")
        else:
            print(f"\nNo duplicate rows")

        return {
            'file': file_path,
            'rows': len(df),
            'columns': len(df.columns),
            'size_mb': os.path.getsize(file_path) / (1024 * 1024),
            'has_label': label_col is not None,
            'has_url': url_col is not None,
            'label_col': label_col,
            'url_col': url_col,
            'missing_values': missing.sum(),
            'duplicates': duplicates,
            'df': df
        }

    except pd.errors.EmptyDataError:
        print(f"Error: File is empty")
        return None
    except pd.errors.ParserError as e:
        print(f"Error reading file: {e}")
        return None
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return None


def main():
    """
    Check all available datasets and recommend best option
    """
    print("=" * 70)
    print("Checking Available Datasets")
    print("=" * 70)

    # List of potential dataset files
    datasets = [
        'datasets/phishing.csv',
        'datasets/dataset_phishing.csv',
        'datasets/phishing_website_dataset.csv'
    ]

    results = []

    for dataset in datasets:
        result = check_dataset(dataset)
        if result:
            results.append(result)

    # Select best dataset
    if results:
        print(f"\n{'=' * 70}")
        print("Recommendation:")
        print(f"{'=' * 70}")

        # Best dataset has label, URL, most rows, fewest issues
        best = max(
            results,
            key=lambda x: (
                x['has_label'],
                x['has_url'],
                x['rows'],
                -x['missing_values'],
                -x['duplicates']
            )
        )

        print(f"\nBest Dataset: {best['file']}")
        print(f"   Rows: {best['rows']:,}")
        print(f"   Size: {best['size_mb']:.2f} MB")
        print(f"   Label column: {'Found' if best['has_label'] else 'Missing'}")
        print(f"   URL column: {'Found' if best['has_url'] else 'Missing'}")
        print(f"   Missing values: {best['missing_values']}")
        print(f"   Duplicate rows: {best['duplicates']}")

        if best['has_label'] and best['has_url']:
            print(f"\nUse this dataset for training:")
            print(f"   dataset_path = '{best['file']}'")

            if best['label_col']:
                print(f"\nLabel column name: '{best['label_col']}'")
            if best['url_col']:
                print(f"URL column name: '{best['url_col']}'")

            # Training instructions
            print(f"\nTo train models:")
            print(f"   python ml_model.py")
            print(f"   python deep_learning_model.py")
        else:
            print(f"\nWarning: Dataset is incomplete")
            if not best['has_label']:
                print(f"   Missing: Label column")
            if not best['has_url']:
                print(f"   Missing: URL column")

        print(f"\n{'=' * 70}")

    else:
        print(f"\nNo valid datasets found!")
        print(f"\nPlease ensure:")
        print(f"   1. 'datasets' folder exists")
        print(f"   2. CSV file is in the folder")
        print(f"   3. File contains 'url' and 'label' columns")
        print(f"\nYou can create a simple dataset using:")
        print(f"   python create_dataset.py")

    print(f"\n{'=' * 70}")
    print("Check Complete")
    print(f"{'=' * 70}\n")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\nInterrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        import traceback

        traceback.print_exc()
        sys.exit(1)