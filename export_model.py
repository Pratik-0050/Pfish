"""
Script to export your trained model from the Jupyter notebook
Run this after opening your 'ML model.ipynb' in Jupyter or VSCode
"""

import pickle
import sys

def export_model_from_notebook():
    """
    Instructions for exporting model from 'ML model.ipynb':
    
    1. Open C:\Users\prati\Downloads\ML model.ipynb in Jupyter Notebook or VSCode
    2. Find the cell where your trained model variable is (e.g., 'model', 'clf', 'rf_model')
    3. Add and run this cell at the end of your notebook:
    
    ```python
    import pickle
    # Replace 'model' with your actual model variable name
    model_variable_name = model  # Change 'model' to your variable name
    with open('model.pkl', 'wb') as f:
        pickle.dump(model_variable_name, f)
    print("Model exported to model.pkl")
    ```
    
    4. The model.pkl file will be created in the notebook's directory
    5. Move model.pkl to: c:\Users\prati\OneDrive\Desktop\Projects\Phish\models\model.pkl
    """
    print("=" * 60)
    print("MODEL EXPORT INSTRUCTIONS")
    print("=" * 60)
    print("Your notebook: C:/Users/prati/Downloads/ML model.ipynb")
    print("\nSteps to export your trained model:")
    print("1. Open the notebook in Jupyter or VSCode")
    print("2. Find your trained model variable (e.g., model, clf, classifier)")
    print("3. Add this cell at the end:")
    print("\n   import pickle")
    print("   # Replace 'model' with your actual model variable name")
    print("   with open('model.pkl', 'wb') as f:")
    print("       pickle.dump(model, f)  # Change 'model' to your variable")
    print("\n4. Run the cell - model.pkl will be created")
    print("5. Move model.pkl to: models\\model.pkl")
    print("\n" + "=" * 60)
    
    # Check if model already exists
    model_path = 'models/model.pkl'
    try:
        with open(model_path, 'rb') as f:
            model = pickle.load(f)
        print(f"\n✓ Model already exists at {model_path}")
        print(f"  Model type: {type(model).__name__}")
        if hasattr(model, 'feature_names_in_'):
            print(f"  Expected features: {list(model.feature_names_in_)}")
        return True
    except FileNotFoundError:
        print(f"\n✗ Model not found at {model_path}")
        print("  Please follow the export instructions above.")
        return False
    except Exception as e:
        print(f"\n✗ Error loading model: {e}")
        return False


if __name__ == '__main__':
    export_model_from_notebook()
