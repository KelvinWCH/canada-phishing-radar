import {
  blendCameras,
  boundsOfStage,
  centreCamera,
  findContentBox,
  findViewMiddle,
  frameCircles,
  isRestingCamera,
  panCamera,
  placeOnStage,
  zoomCamera,
} from './graph-camera';
import { RESTING_CAMERA } from '../constants/graph-camera.constants';

const STAGE = { width: 800, height: 400 };
const MAX_ZOOM = 4;
const BOUNDS = boundsOfStage(STAGE, 1, MAX_ZOOM);
const IDENTITY_FIT = { scale: 1, from: { x: 0, y: 0 }, to: { x: 0, y: 0 } };

describe('graph camera', () => {
  const fit = { scale: 1.2, from: { x: 300, y: 150 }, to: { x: 400, y: 200 } };

  describe('zoom and pan', () => {
    it('keeps the point under the pointer still while zooming', () => {
      const layoutPoint = { x: 480, y: 60 };
      const anchor = placeOnStage(layoutPoint, fit, RESTING_CAMERA, STAGE);
      const camera = zoomCamera(RESTING_CAMERA, 2, anchor, BOUNDS);
      const placed = placeOnStage(layoutPoint, fit, camera, STAGE);
      expect(placed.x).toBeCloseTo(anchor.x, 9);
      expect(placed.y).toBeCloseTo(anchor.y, 9);
    });

    it('zooms no further out than the bounds allow, and no further in than the cap', () => {
      const centre = { x: 400, y: 200 };
      expect(zoomCamera(RESTING_CAMERA, 0.5, centre, BOUNDS)).toEqual(RESTING_CAMERA);
      expect(zoomCamera(RESTING_CAMERA, 100, centre, BOUNDS).zoom).toBe(MAX_ZOOM);
      const roomy = boundsOfStage(STAGE, 0.6, MAX_ZOOM);
      expect(zoomCamera(RESTING_CAMERA, 0.8, centre, roomy).zoom).toBeCloseTo(0.8, 9);
      expect(zoomCamera(RESTING_CAMERA, 0.1, centre, roomy).zoom).toBe(0.6);
    });

    it('pans at any zoom, as a street map does', () => {
      expect(panCamera(RESTING_CAMERA, 50, -30, BOUNDS)).toEqual({ zoom: 1, panX: 50, panY: -30 });
      const zoomed = { zoom: 2, panX: 0, panY: 0 };
      expect(panCamera(zoomed, 30, -20, BOUNDS)).toEqual({ zoom: 2, panX: 30, panY: -20 });
    });

    it('keeps a quarter of the stage showing network however far it is dragged', () => {
      const dragged = panCamera(RESTING_CAMERA, 5000, -5000, BOUNDS);
      expect(dragged).toEqual({ zoom: 1, panX: 600, panY: -300 });
      const left = placeOnStage({ x: 0, y: 0 }, IDENTITY_FIT, dragged, STAGE);
      expect(STAGE.width - left.x).toBe(200);
      expect(panCamera({ zoom: 2, panX: 0, panY: 0 }, 5000, -5000, BOUNDS)).toEqual({
        zoom: 2,
        panX: 1000,
        panY: -500,
      });
    });

    it('keeps half of a small network on the stage', () => {
      const small = {
        ...BOUNDS,
        content: { left: 380, top: 190, right: 420, bottom: 210 },
      };
      const dragged = panCamera(RESTING_CAMERA, 5000, 5000, small);
      expect(dragged).toEqual({ zoom: 1, panX: 400, panY: 200 });
      expect(380 + dragged.panX).toBe(STAGE.width - 20);
      expect(190 + dragged.panY).toBe(STAGE.height - 10);
    });

    it('eases between two views and lands exactly on the goal', () => {
      const from = { zoom: 2.56, panX: 37, panY: -11 };
      expect(blendCameras(from, RESTING_CAMERA, 0)).toEqual(from);
      expect(blendCameras(from, RESTING_CAMERA, 0.5)).toEqual({
        zoom: 1.78,
        panX: 18.5,
        panY: -5.5,
      });
      expect(isRestingCamera(blendCameras(from, RESTING_CAMERA, 1))).toBe(true);
      expect(isRestingCamera(from)).toBe(false);
    });
  });

  describe('findContentBox', () => {
    it('puts the circles through the fit, edges included', () => {
      const circles = [
        { x: 300, y: 150, radius: 5 },
        { x: 350, y: 170, radius: 5 },
      ];
      expect(findContentBox(circles, fit, STAGE)).toEqual({
        left: 400 - 5 * 1.2,
        top: 200 - 5 * 1.2,
        right: 400 + 55 * 1.2,
        bottom: 200 + 25 * 1.2,
      });
    });

    it('is the whole stage without circles', () => {
      expect(findContentBox([], fit, STAGE)).toEqual({ left: 0, top: 0, right: 800, bottom: 400 });
    });
  });

  describe('frameCircles', () => {
    it('zooms in until a few nodes fill the stage, with their middle in the middle', () => {
      const circles = [
        { x: 300, y: 150, radius: 5 },
        { x: 350, y: 170, radius: 5 },
      ];
      const camera = frameCircles(circles, fit, boundsOfStage(STAGE, 1, 10), 40, 10);
      expect(camera.zoom).toBeCloseTo(320 / 36, 9);
      const lowest = placeOnStage({ x: 295, y: 145 }, fit, camera, STAGE);
      const highest = placeOnStage({ x: 355, y: 175 }, fit, camera, STAGE);
      expect((lowest.x + highest.x) / 2).toBeCloseTo(400, 6);
      expect((lowest.y + highest.y) / 2).toBeCloseTo(200, 6);
      expect(highest.y - lowest.y).toBeCloseTo(320, 6);
    });

    it('zooms no further than the cap, and only centres what already fills the stage', () => {
      const one = [{ x: 300, y: 150, radius: 1 }];
      expect(frameCircles(one, fit, BOUNDS, 40, 3).zoom).toBe(3);
      const wide = [
        { x: -1000, y: 0, radius: 1 },
        { x: 1000, y: 300, radius: 1 },
      ];
      const framed = frameCircles(wide, fit, BOUNDS, 40, 3);
      expect(framed.zoom).toBe(1);
      const middle = placeOnStage({ x: 0, y: 150 }, fit, framed, STAGE);
      expect(middle.x).toBeCloseTo(400, 6);
      expect(middle.y).toBeCloseTo(200, 6);
      expect(frameCircles([], fit, BOUNDS, 40, 3)).toEqual(RESTING_CAMERA);
    });

    it("zooms out past the resting view to fit a wide set, as far as the bounds' least zoom", () => {
      const wide = [
        { x: -1000, y: 0, radius: 1 },
        { x: 1000, y: 300, radius: 1 },
      ];
      const framed = frameCircles(wide, fit, boundsOfStage(STAGE, 0.25, 3), 40, 3);
      expect(framed.zoom).toBeCloseTo(720 / 2402.4, 9);
      const left = placeOnStage({ x: -1001, y: 0 }, fit, framed, STAGE);
      const right = placeOnStage({ x: 1001, y: 0 }, fit, framed, STAGE);
      expect(right.x - left.x).toBeCloseTo(720, 6);
      expect(frameCircles(wide, fit, boundsOfStage(STAGE, 0.9, 3), 40, 3).zoom).toBe(0.9);
    });

    it('frames a far corner of the network exactly, since the network reaches it', () => {
      const corner = { x: -400, y: -200, radius: 1 };
      const network = [corner, { x: 300, y: 150, radius: 1 }];
      const bounds = { ...BOUNDS, content: findContentBox(network, fit, STAGE) };
      const camera = frameCircles([corner], fit, bounds, 40, 2);
      expect(camera.zoom).toBe(2);
      const landed = placeOnStage(corner, fit, camera, STAGE);
      expect(landed.x).toBeCloseTo(400, 6);
      expect(landed.y).toBeCloseTo(200, 6);
    });

    it('frames into the part of the stage an inset leaves free, beside a panel', () => {
      const circles = [
        { x: 300, y: 150, radius: 5 },
        { x: 350, y: 170, radius: 5 },
      ];
      const inset = { top: 40, right: 0, bottom: 0, left: 400 };
      const camera = frameCircles(circles, fit, boundsOfStage(STAGE, 1, 10), 20, 10, inset);
      expect(camera.zoom).toBeCloseTo(360 / 72, 9);
      const lowest = placeOnStage({ x: 295, y: 145 }, fit, camera, STAGE);
      const highest = placeOnStage({ x: 355, y: 175 }, fit, camera, STAGE);
      expect((lowest.x + highest.x) / 2).toBeCloseTo(600, 6);
      expect((lowest.y + highest.y) / 2).toBeCloseTo(220, 6);
      expect(lowest.x).toBeGreaterThan(400);
    });
  });

  describe('view middle and centring', () => {
    it('finds the middle of the free part of the stage', () => {
      expect(findViewMiddle(STAGE, { top: 0, right: 0, bottom: 0, left: 0 })).toEqual({
        x: 400,
        y: 200,
      });
      expect(findViewMiddle(STAGE, { top: 80, right: 0, bottom: 20, left: 360 })).toEqual({
        x: 580,
        y: 230,
      });
      expect(findViewMiddle(STAGE, { top: 0, right: 0, bottom: 0, left: 900 })).toEqual({
        x: 900,
        y: 200,
      });
    });

    it('puts a fitted point on the goal at the asked zoom, as far as the pan allows', () => {
      const camera = centreCamera({ x: 500, y: 250 }, { x: 450, y: 200 }, 2, BOUNDS);
      expect(camera.zoom).toBe(2);
      const landed = placeOnStage({ x: 500, y: 250 }, IDENTITY_FIT, camera, STAGE);
      expect(landed).toEqual({ x: 450, y: 200 });
      expect(centreCamera({ x: 0, y: 0 }, { x: 800, y: 400 }, 2, BOUNDS)).toEqual({
        zoom: 2,
        panX: 1000,
        panY: 500,
      });
    });
  });
});
