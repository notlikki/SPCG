import sys
import os
import json
import numpy as np
import imageio.v3 as iio
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
try:
    from python_backend.video_utils import content_hash
except ImportError:
    from video_utils import content_hash
from PIL import Image, ImageOps

MISMATCH_THRESHOLD = 6.0

def load_image_exif_safe(image_path):
    with Image.open(image_path) as img:
        img = ImageOps.exif_transpose(img)
        img = img.convert("RGB")
        return np.array(img)

def resize_image(img, new_h, new_w):
    try:
        import cv2
        return cv2.resize(img, (new_w, new_h))
    except ImportError:
        try:
            from PIL import Image
            try:
                resample = Image.Resampling.BILINEAR
            except AttributeError:
                resample = Image.BILINEAR
            pil_img = Image.fromarray(img)
            resized_pil = pil_img.resize((new_w, new_h), resample)
            return np.array(resized_pil)
        except ImportError:
            h, w, c = img.shape
            row_indices = np.clip((np.arange(new_h) * (h / new_h)).astype(int), 0, h - 1)
            col_indices = np.clip((np.arange(new_w) * (w / new_w)).astype(int), 0, w - 1)
            return img[row_indices[:, None], col_indices]

def verify_image(image_path: str, public_key_path: str = "keys/public_key.pem"):
    report = {
        "file": image_path,
        "status": "UNKNOWN",
        "failure_type": None,
        "mismatched_blocks": [],
        "mismatch_regions": [],
        "tamper_map": None
    }

    # 1. Load Public Key
    try:
        with open(public_key_path, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
    except Exception as e:
        report["status"] = "ERROR"
        report["failure_type"] = f"Key Load Failed: {e}"
        return report

    # 2. Multi-Provenance Discovery
    provenance_dir = "provenance"
    candidates = []
    
    # Find all hash files
    try:
        if not os.path.exists(provenance_dir):
            os.makedirs(provenance_dir)
            
        hash_files = [f for f in os.listdir(provenance_dir) if f.startswith("hashes_") and f.endswith(".json")]
        
        # Also include legacy/latest 'image_hashes.json' if it exists, for backward compatibility
        if os.path.exists(os.path.join(provenance_dir, "image_hashes.json")):
            hash_files.append("image_hashes.json")
            
    except Exception as e:
        report["status"] = "ERROR"
        report["failure_type"] = f"Provenance Scan Failed: {e}"
        return report

    if not hash_files:
        report["status"] = "FAILED"
        report["failure_type"] = "NO_PROVENANCE_FOUND"
        return report

    # 3. Load Image to verify
    try:
        image = load_image_exif_safe(image_path)
    except Exception:
        report["status"] = "ERROR" 
        return report
    
    h, w, _ = image.shape
    
    best_match_score = -1
    best_candidate_report = None
    
    # Iterate through all available provenance files to find the correct origin
    for hash_file in hash_files:
        candidate_uuid = hash_file.replace("hashes_", "").replace(".json", "")
        # Handle legacy filename
        if hash_file == "image_hashes.json":
            candidate_uuid = "legacy"
            sig_file = "image_sig.bin"
        else:
            sig_file = f"sig_{candidate_uuid}.bin"
            
        json_path = os.path.join(provenance_dir, hash_file)
        sig_path = os.path.join(provenance_dir, sig_file)
        
        if not os.path.exists(sig_path):
            continue

        try:
            # A. Verify Signature
            with open(json_path, "r") as f:
                prov_json_str = f.read()
                prov_data = json.loads(prov_json_str)

            with open(sig_path, "rb") as f:
                signature = f.read()
                
            data_to_verify = json.dumps(prov_data, sort_keys=True).encode()
            public_key.verify(signature, data_to_verify, ec.ECDSA(hashes.SHA256()))
            
            # Signature Valid -> Calculate Match Score
            if "grid" not in prov_data:
                continue

            GRID_ROWS, GRID_COLS = prov_data["grid"]
            stored_hashes = prov_data["hashes"]
            stored_means = prov_data.get("block_means")
            stored_stds = prov_data.get("block_stds")
            orig_h = prov_data.get("original_height")
            orig_w = prov_data.get("original_width")
            
            dim_changed = False
            eval_image = image
            eval_h, eval_w = h, w

            if orig_h is not None and orig_w is not None and (orig_h != h or orig_w != w):
                dim_changed = True
                eval_image = resize_image(image, orig_h, orig_w)
                eval_h, eval_w = orig_h, orig_w

            if len(stored_hashes) != GRID_ROWS * GRID_COLS:
                continue

            block_h = eval_h // GRID_ROWS
            block_w = eval_w // GRID_COLS
            
            match_count = 0
            idx = 0
            mismatches = []
            mismatch_regions = []
            
            # Temporary tamper map for this candidate
            temp_tamper_map = eval_image.copy()
            has_tamper = False
            exact_match_count = 0

            for r in range(GRID_ROWS):
                for c in range(GRID_COLS):
                    y1 = r * block_h
                    y2 = (r + 1) * block_h if r < GRID_ROWS - 1 else eval_h
                    x1 = c * block_w
                    x2 = (c + 1) * block_w if c < GRID_COLS - 1 else eval_w
                    
                    block = eval_image[y1:y2, x1:x2]
                    block_bytes = block.astype(np.uint8).tobytes()
                    curr_hash = content_hash(block_bytes).hex()
                    
                    is_match = False
                    if curr_hash == stored_hashes[idx]:
                        is_match = True
                        exact_match_count += 1
                        print(f"Block {idx}: Hash match.")
                    elif stored_means is not None:
                        curr_mean = np.mean(block, axis=(0, 1))
                        stored_mean = stored_means[idx]
                        mean_diffs = np.abs(curr_mean - stored_mean)
                        max_mean_diff = np.max(mean_diffs)
                        
                        std_pass = True
                        max_std_diff = 0.0
                        if stored_stds is not None:
                            curr_std = np.std(block, axis=(0, 1))
                            stored_std = stored_stds[idx]
                            std_diffs = np.abs(curr_std - stored_std)
                            max_std_diff = np.max(std_diffs)
                            if max_std_diff > MISMATCH_THRESHOLD:
                                std_pass = False
                        
                        if max_mean_diff <= MISMATCH_THRESHOLD and std_pass:
                            is_match = True
                        
                        if stored_stds is not None:
                            print(f"Block {idx}: Mean Diff = {[float(f'{d:.2f}') for d in mean_diffs]} (max={max_mean_diff:.2f}), "
                                  f"Std Diff = {[float(f'{d:.2f}') for d in std_diffs]} (max={max_std_diff:.2f}) -> {'Match' if is_match else 'Mismatch'}")
                        else:
                            print(f"Block {idx}: Mean Diff = {[float(f'{d:.2f}') for d in mean_diffs]} (max={max_mean_diff:.2f}) -> {'Match' if is_match else 'Mismatch'}")
                    
                    if is_match:
                        match_count += 1
                    else:
                        has_tamper = True
                        mismatches.append(idx)
                        
                        # Find the tightest bounding box of changed pixels inside the mismatched block
                        box_y1, box_y2, box_x1, box_x2 = y1, y2, x1, x2
                        if stored_means is not None:
                            stored_mean = stored_means[idx]
                            pixel_diffs = np.abs(block - stored_mean)
                            pixel_max_diff = np.max(pixel_diffs, axis=2)
                            
                            # Use MISMATCH_THRESHOLD to find pixels that deviate from expected mean color
                            mismatch_mask = pixel_max_diff > MISMATCH_THRESHOLD
                            
                            if np.any(mismatch_mask):
                                ys, xs = np.where(mismatch_mask)
                                box_y1 = y1 + int(np.min(ys))
                                box_y2 = y1 + int(np.max(ys)) + 1
                                box_x1 = x1 + int(np.min(xs))
                                box_x2 = x1 + int(np.max(xs)) + 1
                                
                        mismatch_regions.append([box_x1, box_y1, box_x2, box_y2])
                        
                        # Draw Red (on temp map)
                        roi = temp_tamper_map[box_y1:box_y2, box_x1:box_x2].astype(float)
                        red_overlay = np.zeros_like(roi)
                        red_overlay[:] = [255, 0, 0]
                        blended = roi * 0.6 + red_overlay * 0.4
                        temp_tamper_map[box_y1:box_y2, box_x1:box_x2] = blended.astype(np.uint8)
                        
                        # Borders
                        border = 2
                        h_box = box_y2 - box_y1
                        w_box = box_x2 - box_x1
                        actual_border = min(border, h_box // 2, w_box // 2)
                        if actual_border < 1:
                            actual_border = 1
                            
                        temp_tamper_map[box_y1:box_y1+actual_border, box_x1:box_x2] = [255, 0, 0]
                        temp_tamper_map[box_y2-actual_border:box_y2, box_x1:box_x2] = [255, 0, 0]
                        temp_tamper_map[box_y1:box_y2, box_x1:box_x1+actual_border] = [255, 0, 0]
                        temp_tamper_map[box_y1:box_y2, box_x2-actual_border:box_x2] = [255, 0, 0]

                    idx += 1
            
            total_blocks = GRID_ROWS * GRID_COLS
            exact_match_rate = exact_match_count / total_blocks
            
            # Enforce exact match constraints only if dimensions have not changed
            if not dim_changed:
                if exact_match_rate < 0.70:
                    if exact_match_rate < 0.15:
                        raise ValueError("Extremely low exact hash match rate; rejecting candidate.")
                    has_tamper = True

            score = match_count / total_blocks
            
            if dim_changed and not has_tamper:
                border_w = max(4, min(eval_h, eval_w) // 150)
                temp_tamper_map[0:border_w, :] = [255, 191, 0]
                temp_tamper_map[eval_h-border_w:, :] = [255, 191, 0]
                temp_tamper_map[:, 0:border_w] = [255, 191, 0]
                temp_tamper_map[:, eval_w-border_w:] = [255, 191, 0]

            # Save candidate info
            if dim_changed:
                candidate_state = {
                    "uuid": candidate_uuid,
                    "score": score,
                    "status": "TAMPERED",
                    "failure_type": "DIMENSIONS_CHANGED",
                    "mismatched_blocks": mismatches,
                    "mismatch_regions": mismatch_regions,
                    "tamper_map_img": temp_tamper_map,
                    "original_size": f"{orig_w}x{orig_h}",
                    "current_size": f"{w}x{h}",
                    "signed_by": "ECDSA"
                }
            else:
                candidate_state = {
                    "uuid": candidate_uuid,
                    "score": score,
                    "status": "VERIFIED" if not has_tamper else "TAMPERED",
                    "failure_type": None if not has_tamper else "BLOCK_HASH_MISMATCH",
                    "mismatched_blocks": mismatches,
                    "mismatch_regions": mismatch_regions,
                    "tamper_map_img": temp_tamper_map,
                    "original_size": f"{orig_w}x{orig_h}",
                    "current_size": f"{w}x{h}",
                    "signed_by": "ECDSA"
                }
            
            # Pick best match
            if score > best_match_score:
                best_match_score = score
                best_candidate_report = candidate_state
                
                # Optimization: If perfect match, stop looking
                if score == 1.0:
                    break
        
        except InvalidSignature:
            continue # Try next file
        except Exception:
            continue

    # 4. Final Report Generation
    if best_candidate_report:
        report["status"] = best_candidate_report["status"]
        report["failure_type"] = best_candidate_report["failure_type"]
        report["mismatched_blocks"] = best_candidate_report["mismatched_blocks"]
        report["mismatch_regions"] = best_candidate_report.get("mismatch_regions", [])
        report["signed_by"] = best_candidate_report["signed_by"]
        
        if "original_size" in best_candidate_report:
            report["original_size"] = best_candidate_report["original_size"]
        if "current_size" in best_candidate_report:
            report["current_size"] = best_candidate_report["current_size"]

        if best_candidate_report["status"] == "TAMPERED":
            if best_candidate_report.get("tamper_map_img") is not None:
                uuid_str = best_candidate_report.get("uuid", "map")
                map_path = f"provenance/tamper_map_{uuid_str}.png"
                iio.imwrite(map_path, best_candidate_report["tamper_map_img"])
                report["tamper_map"] = map_path
                print(f"Tamper detected (Best Match: {best_match_score:.1%}). Map saved to {map_path}")
            else:
                print(f"Tamper detected: {best_candidate_report['failure_type']}")
        else:
            print(f"Image verified successfully (Match: {best_match_score:.1%})")
            
    else:
        # No valid signature or provenance found matching even partially
        report["status"] = "FAILED"
        report["failure_type"] = "NO_VALID_PROVENANCE_FOUND"

    return report

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python image_verify.py <image.png>")
        sys.exit(1)
    print(json.dumps(verify_image(sys.argv[1]), indent=2))
